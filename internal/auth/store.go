// Package auth owns human credential and session foundations. Human sign-in is
// in internal/oidc; no passkey ceremony exists.
package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/authdb"
)

var ErrSessionUnavailable = errors.New("session is unavailable")

const (
	bootstrapLockNamespace int32 = 0x4252
	bootstrapLockValue     int32 = 0x4155
)

type Store struct {
	pool            *pgxpool.Pool
	auditor         audit.Appender
	displayProfiles *brewcrypto.TxCipherFactory
}

func NewStore(pool *pgxpool.Pool, appenders ...audit.Appender) *Store {
	appender := audit.NewPostgresAppender()
	if len(appenders) == 1 && appenders[0] != nil {
		return &Store{pool: pool, auditor: appenders[0]}
	}
	return &Store{pool: pool, auditor: appender}
}

type SessionCredentials struct {
	SessionToken []byte
	CSRFToken    []byte
}

const GeneralSession = authz.GeneralSession

// AuthorizeSession resolves an exact paired credential and scope under
// PostgreSQL time. It returns one unavailable outcome for malformed, revoked,
// expired, and scope-substitution attempts, and names the refusing branch in
// the server log on the way out.
func (store *Store) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (Session, error) {
	session, err := store.authorizeSession(ctx, sessionToken, csrfToken, scope)
	if err == nil {
		if scope == GeneralSession {
			MarkCallerChecked(ctx, session)
		}
		return session, nil
	}
	return Session{}, reportedSessionFailure(ctx, err)
}

func (store *Store) authorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (Session, error) {
	if store == nil || store.pool == nil {
		return Session{}, sessionUnavailable(obs.CauseSessionStoreUnavailable)
	}
	tokenBytes, csrfBytes, ok := sessionCredentialLengths(scope)
	if !ok {
		return Session{}, sessionUnavailable(obs.CauseSessionScopeUnknown)
	}
	if len(sessionToken) != tokenBytes || len(csrfToken) != csrfBytes {
		return Session{}, sessionUnavailable(obs.CauseSessionCredentialLengthInvalid)
	}
	tokenDigest := secretDigest("brewmdm.session-token/v1", sessionToken)
	csrfDigest := secretDigest("brewmdm.session-csrf/v1", csrfToken)
	var result Session
	var ended *sessionEndedError
	err := store.withTx(ctx, func(tx pgx.Tx) error {
		authorized, err := authorizeSessionWithin(ctx, tx, tokenDigest, csrfDigest, scope)
		var endedErr sessionEndedError
		if errors.As(err, &endedErr) {
			// Commit the ended bounds, then refuse.
			ended = &endedErr
			return nil
		}
		var refusal sessionFailure
		if errors.As(err, &refusal) && refusal.cause == obs.CauseSessionNotFound {
			// An unknown, expired or revoked credential is the gate working,
			// not a store failure: roll back without a transaction-failure log.
			return storepkg.ExpectedRollback(err)
		}
		if err != nil {
			return err
		}
		result = authorized
		return nil
	})
	if err != nil {
		return Session{}, err
	}
	if ended != nil {
		return Session{}, ended.failure()
	}
	return result, nil
}

type sessionRenewalSuppressedKey struct{}

// WithoutSessionRenewal marks a context so AuthorizeSession authorizes without
// sliding the idle expiry. Every refusal is unchanged: the mark can only reduce
// renewal, never admit a session the unmarked path would refuse.
func WithoutSessionRenewal(ctx context.Context) context.Context {
	return context.WithValue(ctx, sessionRenewalSuppressedKey{}, true)
}

func sessionRenewalSuppressed(ctx context.Context) bool {
	suppressed, _ := ctx.Value(sessionRenewalSuppressedKey{}).(bool)
	return suppressed
}

// authorizeSessionWithin is the transaction-local half of the gate. Every
// refusal it returns carries the branch that produced it; the public outcome is
// unchanged.
func authorizeSessionWithin(ctx context.Context, tx pgx.Tx, tokenDigest, csrfDigest [sha256.Size]byte, scope authz.SessionScope) (Session, error) {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return Session{}, taggedSessionFailure(obs.CauseSessionClockUnreadable, err)
	}
	stored, err := authdb.New(tx).GetSessionForAuthorization(ctx, authdb.GetSessionForAuthorizationParams{
		TokenDigest: tokenDigest[:],
		CsrfDigest:  csrfDigest[:],
		Scope:       string(scope),
		Now:         pgconv.Timestamptz(now.UTC()),
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// Unknown, revoked, expired and scope-substituted credentials all land
		// here; the gate deliberately cannot tell a caller which it was.
		return Session{}, sessionUnavailable(obs.CauseSessionNotFound)
	case err != nil:
		return Session{}, sessionUnavailable(obs.CauseSessionLookupFailed)
	case !stored.ID.Valid || !stored.UserID.Valid || !stored.FreshAt.Valid || !stored.IdleExpiresAt.Valid || !stored.AbsoluteExpiresAt.Valid ||
		!stored.CreatedAt.Valid || !stored.LastSeenAt.Valid:
		return Session{}, sessionUnavailable(obs.CauseSessionRowIncomplete)
	}
	// Only a session with live OIDC provenance is admitted or renewed.
	if _, err := readOIDCProvenance(ctx, tx, uuid.UUID(stored.UserID.Bytes), uuid.UUID(stored.ID.Bytes)); errors.Is(err, ErrSessionUnavailable) {
		return Session{}, sessionUnavailable(obs.CauseSessionNotFound)
	} else if err != nil {
		return Session{}, sessionUnavailable(obs.CauseSessionLookupFailed)
	}
	// The session is held to the lifetimes set in Settings, read through this
	// transaction on every request, so a change reaches sessions already signed
	// in at their next request.
	lifetimes, err := generalSessionLifetimes(ctx, tx)
	if err != nil {
		return Session{}, taggedSessionFailure(obs.CauseSessionLifetimeUnreadable, ErrSessionUnavailable)
	}
	bounds, reason, err := applyGeneralSessionLifetimes(ctx, tx, lifetimes, stored.ID, stored.CreatedAt, stored.LastSeenAt, stored.IdleExpiresAt, stored.AbsoluteExpiresAt, now)
	if err != nil {
		return Session{}, taggedSessionFailure(obs.CauseSessionTouchFailed, err)
	}
	if reason != "" {
		return Session{}, sessionEndedError{reason: reason}
	}
	storedIdle, storedAbsolute, idleLifetime := bounds.idle, bounds.absolute, lifetimes.Idle
	if sessionRenewalSuppressed(ctx) {
		return Session{
			ID:            uuid.UUID(stored.ID.Bytes).String(),
			UserID:        uuid.UUID(stored.UserID.Bytes).String(),
			Scope:         authz.SessionScope(stored.Scope),
			FreshAt:       stored.FreshAt.Time.UTC(),
			IdleExpiresAt: storedIdle.UTC(),
			IdleRemaining: storedIdle.Sub(now),
			ExpiresAt:     storedAbsolute.UTC(),
		}, nil
	}
	idleExpiresAt := now.Add(idleLifetime)
	if idleExpiresAt.After(storedAbsolute) {
		idleExpiresAt = storedAbsolute
	}
	result := Session{
		ID:            uuid.UUID(stored.ID.Bytes).String(),
		UserID:        uuid.UUID(stored.UserID.Bytes).String(),
		Scope:         authz.SessionScope(stored.Scope),
		FreshAt:       stored.FreshAt.Time.UTC(),
		IdleExpiresAt: idleExpiresAt.UTC(),
		IdleRemaining: idleExpiresAt.Sub(now),
		ExpiresAt:     storedAbsolute.UTC(),
	}
	rows, err := authdb.New(tx).TouchSession(ctx, authdb.TouchSessionParams{
		ID:                stored.ID,
		LastSeenAt:        pgconv.Timestamptz(now.UTC()),
		AbsoluteExpiresAt: pgconv.Timestamptz(storedAbsolute.UTC()),
		IdleExpiresAt:     pgconv.Timestamptz(idleExpiresAt.UTC()),
	})
	if err != nil || rows != 1 {
		if err == nil {
			err = errors.New("session touch did not affect one row")
		}
		return Session{}, taggedSessionFailure(obs.CauseSessionTouchFailed, fmt.Errorf("touch session: %w", err))
	}
	return result, nil
}

type Session struct {
	AgentGrant    *AgentGrant
	ReadGrant     *ReadGrant
	SelectedGrant *SelectedGrant
	ID            string
	UserID        string
	Scope         authz.SessionScope
	FreshAt       time.Time
	IdleExpiresAt time.Time
	IdleRemaining time.Duration
	ExpiresAt     time.Time
}

func NewSessionCredentials(scope authz.SessionScope, randomSource io.Reader) (SessionCredentials, error) {
	if randomSource == nil {
		return SessionCredentials{}, errors.New("random source is required")
	}
	tokenBytes, csrfBytes, ok := sessionCredentialLengths(scope)
	if !ok {
		return SessionCredentials{}, errors.New("session scope is invalid")
	}
	sessionToken, err := randomBytes(randomSource, tokenBytes)
	if err != nil {
		return SessionCredentials{}, err
	}
	csrfToken, err := randomBytes(randomSource, csrfBytes)
	if err != nil {
		return SessionCredentials{}, err
	}
	return SessionCredentials{SessionToken: sessionToken, CSRFToken: csrfToken}, nil
}

func (store *Store) withTx(ctx context.Context, operation func(pgx.Tx) error) error {
	if store == nil || store.pool == nil {
		return errors.New("auth store is unavailable")
	}
	return storepkgWithTx(ctx, store.pool, operation)
}

func storepkgWithTx(ctx context.Context, pool *pgxpool.Pool, operation func(pgx.Tx) error) error {
	return storepkg.WithTx(ctx, pool, pgx.TxOptions{}, operation)
}

func randomBytes(randomSource io.Reader, length int) ([]byte, error) {
	value := make([]byte, length)
	if _, err := io.ReadFull(randomSource, value); err != nil {
		return nil, fmt.Errorf("generate random credential material: %w", err)
	}
	return value, nil
}

func secretDigest(domain string, value []byte) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}

// sessionLifetimesTx is what a new session is issued with: the lifetimes set in
// Settings, read through tx.
func sessionLifetimesTx(ctx context.Context, tx pgx.Tx) (time.Duration, time.Duration, error) {
	lifetimes, err := generalSessionLifetimes(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	idle, absolute := lifetimes.mintLifetimes()
	return idle, absolute, nil
}

func sessionCredentialLengths(scope authz.SessionScope) (int, int, bool) {
	if scope != GeneralSession {
		return 0, 0, false
	}
	limits := browserAuthority()
	return limits.GeneralSessionTokenBytes, limits.GeneralSessionCSRFTokenBytes, true
}

func mintSessionTx(ctx context.Context, tx pgx.Tx, userID string, tokenDigest, csrfDigest [sha256.Size]byte, now time.Time) (Session, error) {
	idleLifetime, absoluteLifetime, err := sessionLifetimesTx(ctx, tx)
	if err != nil {
		return Session{}, err
	}
	result := Session{
		UserID:        userID,
		Scope:         GeneralSession,
		FreshAt:       now,
		IdleExpiresAt: now.Add(idleLifetime),
		ExpiresAt:     now.Add(absoluteLifetime),
	}
	result.IdleRemaining = result.IdleExpiresAt.Sub(now)
	parsedUserID, err := canonicalid.Read(userID)
	if err != nil {
		return Session{}, ErrSessionUnavailable
	}
	created, err := authdb.New(tx).InsertSession(ctx, authdb.InsertSessionParams{
		UserID:            pgtype.UUID{Bytes: parsedUserID, Valid: true},
		Scope:             string(GeneralSession),
		TokenDigest:       tokenDigest[:],
		CsrfDigest:        csrfDigest[:],
		FreshAt:           pgconv.Timestamptz(now.UTC()),
		CreatedAt:         pgconv.Timestamptz(now.UTC()),
		LastSeenAt:        pgconv.Timestamptz(now.UTC()),
		IdleExpiresAt:     pgconv.Timestamptz(result.IdleExpiresAt.UTC()),
		AbsoluteExpiresAt: pgconv.Timestamptz(result.ExpiresAt.UTC()),
	})
	if err != nil || !created.Valid {
		if err == nil {
			err = errors.New("session ID is unavailable")
		}
		return Session{}, fmt.Errorf("mint session: %w", err)
	}
	result.ID = uuid.UUID(created.Bytes).String()
	return result, nil
}

// RequireFreshGeneralSession is the step-up window for a surface whose own
// check has already resolved the principal and its capability under lock: the
// live general session of an active user, with an identity-provider proof inside
// authz.FreshnessWindow. It adds the window and nothing else, so the
// surface's provenance rules are unchanged; an aged proof on a session the
// in-place prompt can refresh is marked step-up-required (#1550).
func RequireFreshGeneralSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() {
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessInputInvalid)
	}
	return requireFreshGeneralSession(ctx, tx, userID.String(), sessionID.String(), now)
}

// requireFreshGeneralSession refuses every unmet condition with
// ErrSessionUnavailable, recorded and carried as a closed cause.
func requireFreshGeneralSession(ctx context.Context, tx pgx.Tx, userID, sessionID string, now time.Time) error {
	parsedUserID, err := canonicalid.Read(userID)
	if err != nil {
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessInputInvalid)
	}
	parsedSessionID, err := canonicalid.Read(sessionID)
	if err != nil {
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessInputInvalid)
	}
	principal, err := ResolveSessionPrincipal(ctx, tx, parsedUserID, parsedSessionID, now, LockUpdate)
	switch {
	case err != nil:
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessPrincipalUnresolved)
	case !freshEnough(ctx, true, principal.oidc.provedAt, principal.observedAt):
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessOutsideWindow)
	}
	return nil
}
