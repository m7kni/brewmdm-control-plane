package enrol

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// issuerHoldsGrant reports whether the profile that carries this challenge may
// still be used as far as its issuer is concerned. A profile an agent
// credential issued (#1767) is usable only while that credential still holds
// its grant; any other profile has no issuing credential and is unaffected.
//
// It share-locks the credential and then its Owner until the transaction ends,
// so a revocation either precedes the use and refuses it or follows it. Call it
// before taking a profile lineage or device channel lock: retirement takes
// those after the Owner.
func issuerHoldsGrant(ctx context.Context, tx pgx.Tx, challenge [32]byte) (bool, error) {
	var user, token, use uuid.UUID
	err := tx.QueryRow(ctx, `SELECT receipt.actor_user_id,credential_use.actor_token_id,credential_use.id
FROM mdm_profile_issuance_receipts AS receipt
JOIN api_token_audit_events AS credential_use ON credential_use.id=receipt.agent_use_id
WHERE receipt.challenge_sha256=$1`, challenge[:]).Scan(&user, &token, &use)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	err = auth.RequireEnrolmentProfileIssuer(ctx, tx, user, token, use, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return false, nil
	}
	return err == nil, err
}
