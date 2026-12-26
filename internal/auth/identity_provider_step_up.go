package auth

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrElevationEnded refuses an identity-provider step-up begun before the
// session's elevated access was ended: its proof generation has moved on.
var ErrElevationEnded = errors.New("elevated access was ended after this step-up began")

// RecordIdentityProviderStepUpTx refreshes the passkey-independent step-up
// proof of one live SSO session (#1550 AC6). The caller has verified a fresh
// identity-provider re-authentication for identityID and holds, in this
// transaction, the connection, identity and user locks in the final login
// order; this locks the session last and moves only its fresh_at. Cookies,
// CSRF token and lifetimes are unchanged, and no session is minted. The
// session must be bound to exactly that identity, so a re-authentication as a
// different provider subject never refreshes it, a session the lifetimes in
// force have ended (#1567) is refused here, since the callback never passes the
// session gate, and it must still carry the proof generation the attempt began
// under (ErrElevationEnded). The proof is independent of passkey code: it
// survives the removal of passkeys (issue 1656).
func RecordIdentityProviderStepUpTx(ctx context.Context, tx pgx.Tx, userID, sessionID, identityID uuid.UUID, startedGeneration int64, provedAt time.Time) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || identityID == uuid.Nil || startedGeneration <= 0 || provedAt.IsZero() {
		return ErrSessionUnavailable
	}
	generation, _, err := LockLiveIdentityProviderSessionTx(ctx, tx, userID, sessionID, identityID)
	if err != nil {
		return err
	}
	if generation != startedGeneration {
		return ErrElevationEnded
	}
	tag, err := tx.Exec(ctx, `UPDATE sessions SET fresh_at = $2 WHERE id = $1`, sessionID, provedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrSessionUnavailable
	}
	return nil
}

// LockLiveIdentityProviderSessionTx locks the exact general SSO session and
// reads its proof generation and database time after the lock. It does not
// grant a capability or change the session. Callers supply its resolved OIDC
// identity and take any connection, identity and user locks first.
func LockLiveIdentityProviderSessionTx(ctx context.Context, tx pgx.Tx, userID, sessionID, identityID uuid.UUID) (int64, time.Time, error) {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || identityID == uuid.Nil {
		return 0, time.Time{}, ErrSessionUnavailable
	}
	var generation int64
	var idle, absolute time.Time
	err := tx.QueryRow(ctx, `SELECT session.proof_generation, session.idle_expires_at, session.absolute_expires_at
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
WHERE session.id = $1
  AND session.user_id = $2
  AND session.oidc_identity_id = $3
  AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND user_record.state = 'active' AND user_record.removed_at IS NULL
  AND EXISTS (SELECT FROM access_assignments WHERE user_id=user_record.id`+assignmentSetHaving+`)
FOR UPDATE OF session`, sessionID, userID, identityID).Scan(&generation, &idle, &absolute)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, time.Time{}, ErrSessionUnavailable
	}
	if err != nil {
		return 0, time.Time{}, err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return 0, time.Time{}, err
	}
	if !idle.After(now) || !absolute.After(now) {
		return 0, time.Time{}, ErrSessionUnavailable
	}
	if err := requireGeneralSessionLive(ctx, tx, sessionID, now); err != nil {
		return 0, time.Time{}, err
	}
	return generation, now, nil
}
