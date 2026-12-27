package oidc

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"golang.org/x/oauth2"
)

// Identity-provider step-up (#1550 AC6). An SSO session refreshes its
// step-up proof in place by re-authenticating at the identity provider: the
// authorization request asks for prompt=login and max_age set to the browser
// freshness window. The returned ID token must carry an auth_time consistent
// with the attempt start, allowing bounded clock skew, and its issuer and
// subject must be the session's own OIDC identity. The same
// session's fresh_at then moves to now; nothing is minted, no cookie is
// reissued and nobody is signed out. Nothing here touches passkey code.
//
// A step-up attempt is an ordinary oidc_authorization_attempts row whose
// state digest and browser correlation digest use their own domains, the
// correlation one bound to the session. A sign-in callback can never consume
// a step-up attempt, a step-up callback can never consume a sign-in attempt,
// and a step-up attempt completes only for the session that began it.

var (
	// ErrStepUpNotSSO refuses a step-up for a session that is not a live SSO
	// session on the active connection.
	ErrStepUpNotSSO = errors.New("oidc: identity-provider step-up needs a live SSO session")
	// ErrStepUpAuthTimeMissing refuses a provider whose ID token carries no
	// auth_time, so a recent sign-in cannot be confirmed.
	ErrStepUpAuthTimeMissing = errors.New("oidc: identity provider did not report auth_time")
)

// StepUpOutcome is the closed result the callback reports to the console.
type StepUpOutcome string

const (
	StepUpConfirmed       StepUpOutcome = "confirmed"
	StepUpAuthTimeMissing StepUpOutcome = "auth-time-missing"
	StepUpCancelled       StepUpOutcome = "cancelled"
	StepUpFailed          StepUpOutcome = "failed"
)

// StepUpCompletePath is the console page the callback returns a step-up to.
const StepUpCompletePath = "/step-up/complete"

func digestStepUpState(presented string) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte("brewmdm.oidc-step-up-state/v1\x00"))
	_, _ = digest.Write([]byte(presented))
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func digestStepUpCorrelation(sessionID uuid.UUID, presented string) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte("brewmdm.oidc-step-up-correlation/v1\x00"))
	_, _ = digest.Write([]byte(sessionID.String()))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write([]byte(presented))
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func stepUpAttempt(userID, sessionID uuid.UUID) attemptKind {
	return attemptKind{
		stateDigest:       digestStepUpState,
		stepUpSessionID:   sessionID,
		correlationDigest: func(presented string) [sha256.Size]byte { return digestStepUpCorrelation(sessionID, presented) },
		// OpenID Connect Core 3.1.2.1: prompt=login asks the provider to
		// re-authenticate the user; max_age makes auth_time required. Use the
		// browser freshness lifetime so providers that cap expiry at max_age
		// can issue a usable token. The callback checks auth_time independently.
		parameters: []oauth2.AuthCodeOption{
			oauth2.SetAuthURLParam("prompt", "login"),
			oauth2.SetAuthURLParam("max_age", strconv.FormatInt(int64(authz.FreshnessWindow/time.Second), 10)),
		},
		admit: func(ctx context.Context, tx pgx.Tx, connectionID pgtype.UUID, now time.Time) (*int64, error) {
			var generation int64
			err := tx.QueryRow(ctx, `SELECT session.proof_generation
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
JOIN oidc_identities AS identity ON identity.id = session.oidc_identity_id AND identity.user_id = session.user_id
WHERE session.id = $1
  AND session.user_id = $2
  AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND session.idle_expires_at > $3
  AND session.absolute_expires_at > $3
  AND user_record.state = 'active'
  AND identity.state = 'active'
  AND identity.connection_id = $4`, sessionID, userID, now, connectionID).Scan(&generation)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, authenticationFailure{cause: obs.CauseStepUpSessionNotSSO, public: ErrStepUpNotSSO}
			}
			if err != nil {
				return nil, unavailable(obs.CauseIdentityLookupFailed)
			}
			return &generation, nil
		},
	}
}

// BeginStepUp starts an identity-provider re-authentication for the live SSO
// session sessionID of userID. The integration must place BrowserCorrelation
// in a Secure, HttpOnly, SameSite=Lax cookie bound to that session.
func (service *Service) BeginStepUp(ctx context.Context, userID, sessionID uuid.UUID) (AuthorizationRequest, error) {
	if userID == uuid.Nil || sessionID == uuid.Nil {
		return AuthorizationRequest{}, ErrUnavailable
	}
	request, err := service.beginAttempt(ctx, stepUpAttempt(userID, sessionID))
	if err == nil {
		return request, nil
	}
	reportAuthenticationFailure(ctx, obs.RouteOIDCStart, err, obs.CauseUnclassifiedInitiationFailure)
	switch {
	case errors.Is(err, ErrAdmissionExhausted):
		return AuthorizationRequest{}, ErrAdmissionExhausted
	case errors.Is(err, ErrStepUpNotSSO):
		return AuthorizationRequest{}, ErrStepUpNotSSO
	}
	return AuthorizationRequest{}, ErrUnavailable
}

// CompleteStepUp finishes the step-up sessionID began. It returns nil only
// after the session's proof has moved, with its audit, in one transaction.
func (service *Service) CompleteStepUp(ctx context.Context, sessionID uuid.UUID, state, code, browserCorrelation string) error {
	err := service.completeStepUp(ctx, sessionID, state, code, browserCorrelation)
	if err == nil {
		return nil
	}
	reportAuthenticationFailure(ctx, obs.RouteOIDCCallback, err, obs.CauseUnclassifiedCompletionFailure)
	if errors.Is(err, ErrStepUpAuthTimeMissing) {
		return ErrStepUpAuthTimeMissing
	}
	return ErrUnavailable
}

func (service *Service) completeStepUp(ctx context.Context, sessionID uuid.UUID, state, code, browserCorrelation string) error {
	if sessionID == uuid.Nil {
		return unavailable(obs.CauseCompletionDependenciesIncomplete)
	}
	claimed, verified, err := service.exchangeAttempt(ctx, stepUpAttempt(uuid.Nil, sessionID), state, code, browserCorrelation)
	if err != nil {
		return err
	}
	return service.finishVerifiedStepUp(ctx, sessionID, claimed, verified)
}

// finishVerifiedStepUp settles a claimed attempt after provider verification.
func (service *Service) finishVerifiedStepUp(ctx context.Context, sessionID uuid.UUID, claimed claimedAuthorization, verified verifiedIdentity) error {
	if claimed.stepUpProofGeneration == nil {
		return unavailable(obs.CauseStepUpElevationEnded)
	}
	if verified.authTime.IsZero() {
		return authenticationFailure{cause: obs.CauseStepUpAuthTimeMissing, public: ErrStepUpAuthTimeMissing}
	}
	leeway, err := stepUpAuthTimeLeeway()
	if err != nil {
		return unavailable(obs.CauseCompletionDependenciesIncomplete)
	}
	// auth_time is whole seconds; the attempt start is truncated to match.
	// A re-authentication older than the attempt itself, less the bounded
	// clock-skew leeway, is not this step-up.
	if verified.authTime.Before(claimed.startedAt.Truncate(time.Second).Add(-leeway)) {
		return unavailable(obs.CauseStepUpAuthTimeStale)
	}
	// The emergency Owner's step-up proves its entitlement again (#1666).
	reserved, err := service.reservedSubject(ctx, claimed.connectionID, verified.identity)
	if err != nil {
		return err
	}
	if reserved {
		_, err := service.completeEmergency(ctx, claimed, verified, nil, sessionID)
		return err
	}
	return storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		identity, err := lockOIDCIdentityForStepUp(ctx, tx, claimed.connectionID, claimed.connection, verified.identity)
		if err != nil {
			return err
		}
		if err := service.requireCurrentStartupBinding(ctx, tx, claimed.connectionID); err != nil {
			return err
		}
		now, err := lockStepUpCompletion(ctx, tx, claimed, identity, sessionID)
		if err != nil {
			return err
		}
		if verified.authTime.After(now.Add(leeway)) {
			return unavailable(obs.CauseStepUpAuthTimeStale)
		}
		if !strictlyBeforeTokenExpiry(now, verified.expiresAt) {
			return unavailable(obs.CauseIDTokenExpiredAtMint)
		}
		if err := recordStepUpProof(ctx, tx, claimed, identity, sessionID, now); err != nil {
			return err
		}
		entry, err := audit.NewUserAuthenticated(identity.userID.String())
		if err != nil {
			return unavailable(obs.CauseAuditEntryInvalid)
		}
		if err := service.auditor.Append(ctx, tx, entry); err != nil {
			return unavailable(obs.CauseAuditAppendFailed)
		}
		return setStepUpOutcome(ctx, tx, claimed.attemptID, "completed")
	})
}

// recordStepUpProof moves the session's proof under its row lock, for the
// generation the attempt began under: an End now since then refuses it.
func recordStepUpProof(ctx context.Context, tx pgx.Tx, claimed claimedAuthorization, identity lockedOIDCIdentity, sessionID uuid.UUID, now time.Time) error {
	if claimed.stepUpProofGeneration == nil {
		return unavailable(obs.CauseStepUpElevationEnded)
	}
	err := auth.RecordIdentityProviderStepUpTx(ctx, tx, identity.userID, sessionID, identity.identityID, *claimed.stepUpProofGeneration, now)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, auth.ErrElevationEnded):
		return unavailable(obs.CauseStepUpElevationEnded)
	case errors.Is(err, auth.ErrSessionUnavailable):
		return unavailable(obs.CauseStepUpIdentityMismatch)
	}
	return unavailable(obs.CauseStepUpProofUpdateFailed)
}

// stepUpAuthTimeLeeway is the clock-skew allowance on auth_time, from the
// admin API limits file.
func stepUpAuthTimeLeeway() (time.Duration, error) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return 0, err
	}
	return time.Duration(limits.OIDCStepUpAuthTimeLeewaySeconds) * time.Second, nil //nolint:gosec // parseLimits bounds it by the fresh-authentication lifetime.
}

// lockOIDCIdentityForStepUp takes the final-login locks (connection,
// identity, user) for an existing active identity. Step-up never provisions:
// an unknown subject is a mismatch, not a new user.
func lockOIDCIdentityForStepUp(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, expected Connection, identity Identity) (lockedOIDCIdentity, error) {
	if tx == nil || connectionID == uuid.Nil || identity.Issuer == "" || identity.Subject == "" || !validPersistedConnectionConfig(expected) {
		return lockedOIDCIdentity{}, unavailable(obs.CauseIdentityInputsInvalid)
	}
	current, err := lockCurrentConnectionConfig(ctx, tx, connectionID)
	if err != nil || !sameConnectionConfig(current, expected) || current.Issuer != identity.Issuer {
		return lockedOIDCIdentity{}, unavailable(obs.CauseConnectionConfigDrift)
	}
	if err := refuseReservedSubjectTx(ctx, tx, connectionID, identity); err != nil {
		return lockedOIDCIdentity{}, err
	}
	var identityID, userID pgtype.UUID
	err = tx.QueryRow(ctx, `SELECT id, user_id
FROM oidc_identities
WHERE connection_id = $1 AND issuer = $2 AND subject = $3 AND state = 'active'
FOR UPDATE`, connectionID, identity.Issuer, identity.Subject).Scan(&identityID, &userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return lockedOIDCIdentity{}, unavailable(obs.CauseStepUpIdentityMismatch)
	}
	if err != nil || !identityID.Valid || !userID.Valid {
		return lockedOIDCIdentity{}, unavailable(obs.CauseIdentityLookupFailed)
	}
	var lockedUserID pgtype.UUID
	// A user with no console role holds no session authority, so a step-up for
	// one is refused as an inactive user, as sign-in refuses it.
	if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id = $1 AND state = 'active' AND removed_at IS NULL FOR UPDATE`, userID).Scan(&lockedUserID); err != nil || !lockedUserID.Valid {
		return lockedOIDCIdentity{}, unavailable(obs.CauseUserInactive)
	}
	if assigned, err := hasAssignment(ctx, tx, uuid.UUID(lockedUserID.Bytes)); err != nil || !assigned {
		return lockedOIDCIdentity{}, unavailable(obs.CauseUserInactive)
	}
	return lockedOIDCIdentity{identityID: uuid.UUID(identityID.Bytes), userID: uuid.UUID(lockedUserID.Bytes), hasRole: true}, nil
}
