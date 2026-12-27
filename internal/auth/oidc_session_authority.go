package auth

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// OIDC session authority (#1668, slice 3 of the external identity provider
// design #1656). Every human authority decision rests on a live general session
// bound to an active OIDC identity of the active startup-bound connection, and
// elevation rests on that session's identity-provider proof. No other session
// carries authority, and a machine credential's issuing user must hold the same
// active identity. It is the only rule: no caller, context or build selects
// another (#1670).

// oidcProvenance is the OIDC half of a resolved session.
type oidcProvenance struct {
	identityID uuid.UUID
	// provedAt is the session's elevation proof. A startup-bound sign-in
	// starts it at the edge of the window, so only a step-up opens one.
	provedAt time.Time
}

// readOIDCProvenance reads the identity, connection and proof of a session
// whose user and session rows the caller has already resolved, and locked in
// the locking modes. It is a later statement than those locks and takes none:
// every writer that deactivates an identity disables its user, and every
// writer that retires a connection revokes its sessions, in the same
// transaction, so under the caller's locks no such change can commit. The
// session lock is what holds off a retirement, which touches no ordinary user;
// the sessionless checks below rest on other locks. Taking
// the connection or identity row here instead would invert the order sign-in
// and step-up take (connection, identity, user, session) against callers that
// already hold the user.
func readOIDCProvenance(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID) (oidcProvenance, error) {
	var found oidcProvenance
	err := tx.QueryRow(ctx, `SELECT identity.id, session.fresh_at
FROM sessions AS session
JOIN oidc_identities AS identity ON identity.id = session.oidc_identity_id AND identity.user_id = session.user_id
JOIN oidc_connections AS connection ON connection.id = identity.connection_id AND connection.issuer = identity.issuer
WHERE session.id = $1
  AND session.user_id = $2
  AND EXISTS (SELECT FROM access_assignments WHERE user_id=session.user_id`+assignmentSetHaving+`)
  AND identity.state = 'active'
  AND connection.state = 'active'
  AND connection.trust_digest IS NOT NULL`, sessionID, userID).Scan(&found.identityID, &found.provedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return oidcProvenance{}, ErrSessionUnavailable
	}
	return found, err
}

// requireOIDCActor refuses a user with no active identity on the active
// startup-bound connection: a machine credential issued by a local-only user
// carries no authority. The caller has resolved the active user, and locked its
// row in the locking modes, which holds off an identity's end but not its
// connection's retirement. A caller that also holds the token row is safe from
// that too: retirement locks the affected tokens first. A background intent
// (RequireActiveUserCapability) holds neither token nor session, and the race is
// accepted: an intent already materialising when its namespace retires may
// commit once, as if it had run just before. The next one is refused.
func requireOIDCActor(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	var active bool
	if err := tx.QueryRow(ctx, `SELECT `+activeOIDCActorSQL+` FROM (SELECT $1::uuid AS user_id) requester`, userID).Scan(&active); err != nil {
		return err
	}
	if !active {
		return ErrSessionUnavailable
	}
	return nil
}

const activeOIDCActorSQL = `EXISTS (SELECT 1
FROM oidc_identities AS identity
JOIN oidc_connections AS connection ON connection.id = identity.connection_id AND connection.issuer = identity.issuer
WHERE identity.user_id = requester.user_id
  AND identity.state = 'active'
  AND connection.state = 'active'
  AND connection.trust_digest IS NOT NULL)`

// OIDCIdentityActive reports whether identityID is still userID's active
// identity on the active startup-bound connection. A background worker uses it
// to recheck the recorded provenance of an accepted effect. It takes no lock:
// the caller holds the connection (LockOIDCIdentityConnection) and then the user
// row, so neither a retirement nor the identity's end commits before the effect.
func OIDCIdentityActive(ctx context.Context, tx pgx.Tx, identityID, userID uuid.UUID) (bool, error) {
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1
FROM oidc_identities AS identity
JOIN oidc_connections AS connection ON connection.id = identity.connection_id AND connection.issuer = identity.issuer
WHERE identity.id = $1
  AND identity.user_id = $2
  AND identity.state = 'active'
  AND connection.state = 'active'
  AND connection.trust_digest IS NOT NULL)`, identityID, userID).Scan(&active)
	return active, err
}

// LockOIDCIdentityConnection holds the connection of identityID FOR SHARE, so
// its retirement waits for the caller's transaction. Call it before locking the
// user: sign-in and step-up take connection, identity, user, session. It decides
// nothing; a retirement that committed first is seen by OIDCIdentityActive.
func LockOIDCIdentityConnection(ctx context.Context, tx pgx.Tx, identityID uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT connection.id
FROM oidc_connections AS connection
JOIN oidc_identities AS identity ON identity.connection_id = connection.id
WHERE identity.id = $1
FOR SHARE OF connection`, identityID)
	return err
}

// LockSessionOIDCIdentity holds the identity that proved a session, so a caller
// may lock the user and later insert a row whose foreign key names it. The key
// check takes the same FOR KEY SHARE, which waits for the FOR UPDATE that
// sign-in, step-up and provisioning hold before they take the user: call this
// before locking the user (#1669). It decides nothing.
func LockSessionOIDCIdentity(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT identity.id
FROM oidc_identities AS identity
JOIN sessions AS session ON session.oidc_identity_id = identity.id
WHERE session.id = $1 AND session.user_id = $2
FOR KEY SHARE OF identity`, sessionID, userID)
	return err
}

// OIDCIdentity is the identity that proved this principal's session. A
// principal resolved without a session has none.
func (principal Principal) OIDCIdentity() (uuid.UUID, bool) {
	return principal.oidc.identityID, principal.oidc.identityID != uuid.Nil
}

// requireOIDCSessionAuthority decides a capability for an OIDC session. A
// session that lacks the capability is denied without a step-up prompt; one
// that holds it and refuses only on the window is marked step-up-required.
func requireOIDCSessionAuthority(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, mode LockMode, capability authz.Capability, fresh bool) (bool, time.Time, error) {
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, mode)
	if err != nil {
		return false, now, err
	}
	allowed, err := decidePrincipalCapability(ctx, tx, principal, uuid.NullUUID{}, capability, fresh)
	if err != nil {
		return false, principal.observedAt, err
	}
	return allowed, principal.observedAt, nil
}
