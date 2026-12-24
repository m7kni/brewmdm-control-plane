package auth

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type SignInMethod string

// recordSuccessfulSignInTx must be called by the successful method-owned minter
// inside its business transaction/savepoint. Recovery and activity do not call it.
func recordSuccessfulSignInTx(ctx context.Context, tx pgx.Tx, sessionID, userID uuid.UUID, method SignInMethod) error {
	if method != "passkey" && method != "development" && method != "email" && method != "sso" {
		return ErrSessionUnavailable
	}
	result, err := tx.Exec(ctx, `INSERT INTO auth_user_sign_in_summaries(user_id,session_id,signed_in_at,method) SELECT user_id,id,created_at,$3 FROM sessions WHERE id=$1 AND user_id=$2 AND scope='general' ON CONFLICT(user_id) DO UPDATE SET session_id=EXCLUDED.session_id,signed_in_at=EXCLUDED.signed_in_at,method=EXCLUDED.method WHERE (EXCLUDED.signed_in_at,EXCLUDED.session_id)>=(auth_user_sign_in_summaries.signed_in_at,auth_user_sign_in_summaries.session_id)`, sessionID, userID, method)
	if err != nil {
		return fmt.Errorf("record successful sign-in: %w", err)
	}
	// A stale concurrent sign-in may legitimately leave the newer tuple intact.
	if result.RowsAffected() == 0 {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sessions WHERE id=$1 AND user_id=$2 AND scope='general')`, sessionID, userID).Scan(&valid); err != nil || !valid {
			return ErrSessionUnavailable
		}
	}
	return nil
}
