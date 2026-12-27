package auth

import (
	"context"
	"crypto/subtle"
	strictjson "encoding/json/v2"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/authdb"
)

// BrowserSessionView is the closed, secret-free projection returned to the
// browser. An anonymous view intentionally carries no identity or expiry data.
type BrowserSessionView struct {
	// SessionID is internal only, for resolving authority from the same paired
	// browser session as this view. It is never part of the HTTP projection.
	SessionID         string `json:"-"`
	Authenticated     bool
	UserID            string
	DisplayName       string
	Role              authz.Role
	Assignments       []Assignment `json:"-"`
	Scope             authz.SessionScope
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	// EndReason, on an anonymous view only, says why the session the browser
	// still presents ended on its own; empty when it did not or is unknown.
	EndReason SessionEndReason
	// CustomCapabilities projects navigation for custom and multi-role
	// sessions. It is display data, never request authority.
	CustomCapabilities authz.CapabilitySet `json:"-"`
}

// GetBrowserSession resolves paired general-session credentials without
// extending their idle lifetime. Unknown, malformed, revoked, and expired
// credentials all return the same anonymous view; one that still presents a
// session that ended on its own also says why.
//
// The read takes no lock. A session it finds ended by the lifetimes in force is
// locked and judged again before the end is stored, so a session another
// request renewed meanwhile stays live and one it revoked is simply signed out.
func (store *Store) GetBrowserSession(ctx context.Context, sessionToken, csrfToken []byte) (BrowserSessionView, error) {
	limits := browserAuthority()
	if store == nil || store.pool == nil || len(sessionToken) != limits.GeneralSessionTokenBytes || len(csrfToken) != limits.GeneralSessionCSRFTokenBytes || subtle.ConstantTimeCompare(sessionToken, csrfToken) == 1 {
		return BrowserSessionView{}, nil
	}
	tokenDigest := secretDigest("brewmdm.session-token/v1", sessionToken)
	csrfDigest := secretDigest("brewmdm.session-csrf/v1", csrfToken)
	var result BrowserSessionView
	err := store.withTx(ctx, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		queries := authdb.New(tx)
		row, err := queries.GetBrowserSession(ctx, authdb.GetBrowserSessionParams{
			TokenDigest: tokenDigest[:], CsrfDigest: csrfDigest[:], Now: pgconv.Timestamptz(now.UTC()),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			result.EndReason, err = endedBrowserSessionReason(ctx, queries, tokenDigest[:], csrfDigest[:], now)
			return err
		}
		if err != nil || !row.ID.Valid || !row.UserID.Valid || !row.FreshAt.Valid || !row.IdleExpiresAt.Valid || !row.AbsoluteExpiresAt.Valid || !row.CreatedAt.Valid || !row.LastSeenAt.Valid {
			if err == nil {
				err = errors.New("browser session projection is invalid")
			}
			return err
		}
		scope := authz.SessionScope(row.Scope)
		if scope != authz.GeneralSession {
			return errors.New("browser session authority is invalid")
		}
		lifetimes, err := generalSessionLifetimes(ctx, tx)
		if err != nil {
			return err
		}
		bounds := boundGeneralSession(lifetimes, row.CreatedAt.Time, row.LastSeenAt.Time, row.IdleExpiresAt, row.AbsoluteExpiresAt)
		if bounds.endedAt(now) != "" {
			locked, err := queries.GetSessionForAuthorization(ctx, authdb.GetSessionForAuthorizationParams{
				TokenDigest: tokenDigest[:], CsrfDigest: csrfDigest[:], Scope: string(GeneralSession), Now: pgconv.Timestamptz(now.UTC()),
			})
			if errors.Is(err, pgx.ErrNoRows) {
				// Another request ended or revoked it first.
				result.EndReason, err = endedBrowserSessionReason(ctx, queries, tokenDigest[:], csrfDigest[:], now)
				return err
			}
			if err != nil {
				return err
			}
			lockedBounds, reason, err := applyGeneralSessionLifetimes(ctx, tx, lifetimes, locked.ID, locked.CreatedAt, locked.LastSeenAt, locked.IdleExpiresAt, locked.AbsoluteExpiresAt, now)
			if err != nil {
				return err
			}
			if reason != "" {
				// The end is committed with this read; the browser is told why.
				result.EndReason = reason
				return nil
			}
			bounds = lockedBounds
		}
		userID, sessionID := uuid.UUID(row.UserID.Bytes), uuid.UUID(row.ID.Bytes)
		assignments, customCapabilities, err := browserAssignments(ctx, tx, userID, sessionID, now)
		// A session every other route refuses reads as signed out.
		if errors.Is(err, ErrSessionUnavailable) {
			return nil
		}
		if err != nil {
			return err
		}
		result = BrowserSessionView{
			SessionID: sessionID.String(), Authenticated: true, UserID: userID.String(), Role: displayRole(assignments), Scope: scope,
			Assignments:        assignments,
			DisplayName:        store.browserDisplayName(ctx, tx, userID, sessionID),
			CustomCapabilities: customCapabilities,
			IdleExpiresAt:      bounds.idle, AbsoluteExpiresAt: bounds.absolute,
		}
		return nil
	})
	return result, err
}

// endedBrowserSessionReason says why a session the browser still presents ended
// by its own expiry, or "" for one revoked, unknown or no longer usable. Only the
// holder of both exact credentials learns why.
func endedBrowserSessionReason(ctx context.Context, queries *authdb.Queries, tokenDigest, csrfDigest []byte, now time.Time) (SessionEndReason, error) {
	ended, err := queries.GetEndedBrowserSession(ctx, authdb.GetEndedBrowserSessionParams{
		TokenDigest: tokenDigest, CsrfDigest: csrfDigest, Now: pgconv.Timestamptz(now.UTC()),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return storedEndReason(ended.IdleExpiresAt, ended.AbsoluteExpiresAt), nil
}

// RefreshBrowserSession slides only the idle expiry of an active general
// session. It preserves the original freshness proof, identity binding, and
// absolute expiry and returns the database-authoritative cookie lifetime.
func (store *Store) RefreshBrowserSession(ctx context.Context, sessionToken, csrfToken []byte) (Session, BrowserSessionView, error) {
	limits := browserAuthority()
	if store == nil || store.pool == nil || len(sessionToken) != limits.GeneralSessionTokenBytes || len(csrfToken) != limits.GeneralSessionCSRFTokenBytes || subtle.ConstantTimeCompare(sessionToken, csrfToken) == 1 {
		return Session{}, BrowserSessionView{}, ErrSessionUnavailable
	}
	tokenDigest := secretDigest("brewmdm.session-token/v1", sessionToken)
	csrfDigest := secretDigest("brewmdm.session-csrf/v1", csrfToken)
	var session Session
	var view BrowserSessionView
	ended := false
	err := store.withTx(ctx, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		queries := authdb.New(tx)
		locked, err := queries.GetSessionForAuthorization(ctx, authdb.GetSessionForAuthorizationParams{
			TokenDigest: tokenDigest[:], CsrfDigest: csrfDigest[:], Scope: string(GeneralSession), Now: pgconv.Timestamptz(now.UTC()),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSessionUnavailable
		}
		if err != nil || !locked.ID.Valid || !locked.UserID.Valid || !locked.CreatedAt.Valid || !locked.LastSeenAt.Valid {
			if err == nil {
				err = errors.New("refreshed browser session row is incomplete")
			}
			return err
		}
		if _, err := readOIDCProvenance(ctx, tx, uuid.UUID(locked.UserID.Bytes), uuid.UUID(locked.ID.Bytes)); err != nil {
			return err
		}
		lifetimes, err := generalSessionLifetimes(ctx, tx)
		if err != nil {
			return err
		}
		bounds, reason, err := applyGeneralSessionLifetimes(ctx, tx, lifetimes, locked.ID, locked.CreatedAt, locked.LastSeenAt, locked.IdleExpiresAt, locked.AbsoluteExpiresAt, now)
		if err != nil {
			return err
		}
		if reason != "" {
			// Commit the ended bounds, then refuse the refresh.
			ended = true
			return nil
		}
		row, err := queries.RefreshBrowserSession(ctx, authdb.RefreshBrowserSessionParams{
			Now: pgconv.Timestamptz(now.UTC()), AbsoluteExpiresAt: pgconv.Timestamptz(bounds.absolute.UTC()), IdleExpiresAt: pgconv.Timestamptz(now.Add(lifetimes.Idle).UTC()),
			TokenDigest: tokenDigest[:], CsrfDigest: csrfDigest[:],
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSessionUnavailable
		}
		if err != nil || !row.ID.Valid || !row.UserID.Valid || !row.FreshAt.Valid || !row.IdleExpiresAt.Valid || !row.AbsoluteExpiresAt.Valid {
			if err == nil {
				err = errors.New("refreshed browser session projection is invalid")
			}
			return err
		}
		scope := authz.SessionScope(row.Scope)
		if scope != authz.GeneralSession {
			return errors.New("refreshed browser session authority is invalid")
		}
		id := uuid.UUID(row.ID.Bytes)
		userID := uuid.UUID(row.UserID.Bytes)
		assignments, customCapabilities, err := browserAssignments(ctx, tx, userID, id, now)
		if err != nil {
			return err
		}
		freshAt := row.FreshAt.Time.UTC()
		idleExpiresAt := row.IdleExpiresAt.Time.UTC()
		absoluteExpiresAt := row.AbsoluteExpiresAt.Time.UTC()
		session = Session{
			ID: id.String(), UserID: userID.String(), Scope: scope, FreshAt: freshAt,
			IdleExpiresAt: idleExpiresAt, IdleRemaining: idleExpiresAt.Sub(now), ExpiresAt: absoluteExpiresAt,
		}
		view = BrowserSessionView{
			Authenticated: true, UserID: session.UserID, Role: displayRole(assignments), Scope: scope,
			Assignments:        assignments,
			DisplayName:        store.browserDisplayName(ctx, tx, userID, id),
			CustomCapabilities: customCapabilities,
			IdleExpiresAt:      idleExpiresAt, AbsoluteExpiresAt: absoluteExpiresAt,
		}
		return nil
	})
	if err == nil && ended {
		return Session{}, BrowserSessionView{}, ErrSessionUnavailable
	}
	return session, view, err
}

// displayRole matches the people list's sort key, not the user's authority.
func displayRole(assignments []Assignment) authz.Role {
	for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
		for _, a := range assignments {
			if a.Role == role {
				return role
			}
		}
	}
	return authz.Custom
}

// Project the same assignments and provenance as business routes. Do not
// acquire user locks after the refresh locks its session.
func browserAssignments(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) ([]Assignment, authz.CapabilitySet, error) {
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, LockNone)
	var custom authz.CapabilitySet
	if err != nil {
		return nil, custom, err
	}
	if len(principal.Assignments) > 1 || displayRole(principal.Assignments) == authz.Custom {
		custom = authz.CapabilitySetOf(principal.NavigationCapabilities()...)
	}
	return principal.Assignments, custom, nil
}

// LogoutBrowserSession revokes exactly the general session named by the paired
// credentials. Replaying a completed logout is a fixed success and does not
// reveal whether the session was already absent or revoked.
func (store *Store) LogoutBrowserSession(ctx context.Context, sessionToken, csrfToken []byte) error {
	limits := browserAuthority()
	if store == nil || store.pool == nil || len(sessionToken) != limits.GeneralSessionTokenBytes || len(csrfToken) != limits.GeneralSessionCSRFTokenBytes || subtle.ConstantTimeCompare(sessionToken, csrfToken) == 1 {
		return ErrSessionUnavailable
	}
	tokenDigest := secretDigest("brewmdm.session-token/v1", sessionToken)
	csrfDigest := secretDigest("brewmdm.session-csrf/v1", csrfToken)
	return store.withTx(ctx, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return authdb.New(tx).RevokeBrowserSession(ctx, authdb.RevokeBrowserSessionParams{
			RevokedAt: pgconv.Timestamptz(now.UTC()), TokenDigest: tokenDigest[:], CsrfDigest: csrfDigest[:],
		})
	})
}

// SetBrowserDisplayCustody attaches the existing display snapshot reader at startup.
func (store *Store) SetBrowserDisplayCustody(cipher *brewcrypto.TxCipherFactory) error {
	if store == nil || cipher == nil || store.displayProfiles != nil {
		return errors.New("browser display custody is unavailable")
	}
	store.displayProfiles = cipher
	return nil
}

// browserDisplayName runs only after session authorisation. Keep provider
// presentation separate from the account's stored name and recovery address.
// An unavailable snapshot must not abort a session refresh.
func (store *Store) browserDisplayName(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID) string {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return ""
	}
	defer func() { _ = sp.Rollback(ctx) }()
	binding := brewcrypto.OIDCDisplayContext{UserID: userID.String()}
	var sealed brewcrypto.SealedOIDCDisplay
	var name string
	err = sp.QueryRow(ctx, `
SELECT COALESCE(u.display_name,''), i.id::text, i.connection_id::text, i.issuer, i.subject,
       d.nonce, d.ciphertext, d.tag
FROM sessions s
JOIN users u ON u.id=s.user_id
JOIN oidc_identities i ON i.id=s.oidc_identity_id AND i.user_id=s.user_id AND i.state='active'
JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer AND c.state='active' AND c.trust_digest IS NOT NULL
LEFT JOIN oidc_display_snapshots d ON d.oidc_identity_id=i.id AND d.user_id=s.user_id AND u.display_name IS NULL
WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL`, sessionID, userID).Scan(
		&name, &binding.IdentityID, &binding.ConnectionID, &binding.Issuer, &binding.Subject,
		&sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	if err != nil {
		return ""
	}
	if name == "" && len(sealed.Ciphertext) > 0 && store.displayProfiles != nil {
		plain, err := store.displayProfiles.OpenOIDCDisplayInTx(ctx, sp, binding, sealed)
		if err != nil {
			return ""
		}
		defer clear(plain)
		var profile struct {
			Name *string `json:"name"`
		}
		if strictjson.Unmarshal(plain, &profile) != nil || profile.Name == nil {
			return ""
		}
		name = *profile.Name
	}
	if sp.Commit(ctx) != nil {
		return ""
	}
	return name
}
