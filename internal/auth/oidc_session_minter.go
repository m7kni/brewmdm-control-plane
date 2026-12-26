package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"io"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// OIDCGeneralSessionV1 is the closed transaction-bound result consumed by the
// OIDC domain. It carries the one-time plaintext browser credentials only to
// the caller whose identity and audit work commits in this same transaction.
type OIDCGeneralSessionV1 struct {
	Session     Session
	Credentials SessionCredentials
}

// MintOIDCGeneralSessionV1 revalidates the exact active user under lock and
// mints a general session using PostgreSQL time and auth-owned digest/lifetime
// rules. The caller owns the enclosing transaction and therefore the commit or
// rollback of both identity and session effects.
func MintOIDCGeneralSessionV1(ctx context.Context, tx pgx.Tx, userID, identityID uuid.UUID, random io.Reader) (OIDCGeneralSessionV1, error) {
	if ctx == nil || tx == nil || userID == uuid.Nil || identityID == uuid.Nil || random == nil {
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	// Match the OIDC login lock order: connection, exact identity, user. The
	// unlocked first read is only a locator; every binding and active-state
	// fact is revalidated after the corresponding row lock is held.
	var connectionID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT connection_id FROM oidc_identities WHERE id = $1`, identityID).Scan(&connectionID); err != nil || connectionID == uuid.Nil {
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	var lockedConnection uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM oidc_connections WHERE id = $1 AND state = 'active' FOR UPDATE`, connectionID).Scan(&lockedConnection); err != nil || lockedConnection != connectionID {
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	var lockedIdentity uuid.UUID
	if err := tx.QueryRow(ctx, `
SELECT id
FROM oidc_identities
WHERE id = $1 AND connection_id = $2 AND user_id = $3 AND state = 'active'
FOR UPDATE`, identityID, connectionID, userID).Scan(&lockedIdentity); err != nil || lockedIdentity != identityID {
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id = $1 AND state = 'active' AND removed_at IS NULL FOR UPDATE`, userID).Scan(&locked); err != nil || locked != userID {
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	// A writer may have replaced the assignment while the user lock waited.
	var assigned bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM access_assignments WHERE user_id=$1`+assignmentSetHaving+`)`, userID).Scan(&assigned); err != nil || !assigned {
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	credentials, err := NewSessionCredentials(GeneralSession, random)
	if err != nil || len(credentials.SessionToken) == 0 || len(credentials.CSRFToken) == 0 || subtle.ConstantTimeCompare(credentials.SessionToken, credentials.CSRFToken) == 1 {
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	tokenDigest := secretDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := secretDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if tokenDigest == ([sha256.Size]byte{}) || csrfDigest == ([sha256.Size]byte{}) {
		clear(credentials.SessionToken)
		clear(credentials.CSRFToken)
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	minted, err := mintSessionTx(ctx, tx, userID.String(), tokenDigest, csrfDigest, now)
	if err != nil {
		clear(credentials.SessionToken)
		clear(credentials.CSRFToken)
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	bound, err := tx.Exec(ctx, `
UPDATE sessions
SET oidc_identity_id = $1
WHERE id = $2 AND user_id = $3
  AND oidc_identity_id IS NULL`, identityID, minted.ID, userID)
	if err != nil || bound.RowsAffected() != 1 {
		clear(credentials.SessionToken)
		clear(credentials.CSRFToken)
		return OIDCGeneralSessionV1{}, ErrSessionUnavailable
	}
	if err := recordSuccessfulSignInTx(ctx, tx, uuid.MustParse(minted.ID), userID, "sso"); err != nil {
		clear(credentials.SessionToken)
		clear(credentials.CSRFToken)
		return OIDCGeneralSessionV1{}, err
	}
	return OIDCGeneralSessionV1{Session: minted, Credentials: credentials}, nil
}
