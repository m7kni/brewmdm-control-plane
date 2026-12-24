package endpoint

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// lockedPreauthorizedClaimMapping is acquired before any claim or challenge
// row. The lock-free mapping read is repeated after the canonical locks so a
// claim can never silently change between the pre-read and the protected read.
type lockedPreauthorizedClaimMapping struct {
	authorizationID        pgtype.UUID
	authorizationState     string
	authorizationExpiresAt pgtype.Timestamptz
	mintedByUserID         pgtype.UUID
	useID                  pgtype.UUID
	useState               string
	targetGroupID          pgtype.UUID
	endpointID             pgtype.UUID
	deviceID               pgtype.UUID
	keyID                  pgtype.UUID
	useKeyFingerprint      []byte
	// managedDeliveryID is set on a token automatic agent rollout sent.
	managedDeliveryID pgtype.UUID
}

func lockPreauthorizedClaimMapping(ctx context.Context, tx pgx.Tx, claimID pgtype.UUID) (*lockedPreauthorizedClaimMapping, error) {
	var preAuthorizationID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT authorization_id FROM preauthorized_enrollment_authorization_uses WHERE claim_id=$1`, claimID).Scan(&preAuthorizationID); errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil || !preAuthorizationID.Valid {
		return nil, claimFailure(err)
	}
	// A token the retired signed prepare bound to a key has no route left to
	// finish on, so its claim is refused in every phase (#259).
	var result lockedPreauthorizedClaimMapping
	if err := tx.QueryRow(ctx, `SELECT id,state,expires_at,minted_by_user_id,managed_delivery_id FROM preauthorized_enrollment_authorizations WHERE id=$1 AND bound_device_key_fingerprint IS NULL FOR UPDATE`, preAuthorizationID).Scan(
		&result.authorizationID, &result.authorizationState, &result.authorizationExpiresAt, &result.mintedByUserID, &result.managedDeliveryID,
	); err != nil {
		return nil, claimFailure(err)
	}
	// A closed use is still a mapped claim. Refuse it instead of entering the
	// interactive path or replaying a stored completion receipt. A reusable
	// token has many uses, so the use is found by its claim.
	if err := tx.QueryRow(ctx, `SELECT id,state,target_group_id,endpoint_id,device_id,key_id,key_fingerprint FROM preauthorized_enrollment_authorization_uses
		WHERE authorization_id=$1 AND claim_id=$2 AND recovery_closed_at IS NULL FOR UPDATE`, preAuthorizationID, claimID).Scan(
		&result.useID, &result.useState, &result.targetGroupID, &result.endpointID, &result.deviceID, &result.keyID, &result.useKeyFingerprint,
	); err != nil {
		return nil, claimFailure(err)
	}
	var protectedAuthorizationID, protectedUseID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT authorization_id,id FROM preauthorized_enrollment_authorization_uses WHERE claim_id=$1`, claimID).Scan(&protectedAuthorizationID, &protectedUseID); err != nil || protectedAuthorizationID != result.authorizationID || protectedUseID != result.useID {
		return nil, claimFailure(err)
	}
	return &result, nil
}

// verifyAbsentPreauthorizedClaimMapping closes the no-row side of the
// lock-free pre-read. Callers invoke it only after locking the claim row, so a
// mapping inserted between the pre-read and that lock is refused rather than
// silently treated as an interactive claim.
func verifyAbsentPreauthorizedClaimMapping(ctx context.Context, tx pgx.Tx, claimID pgtype.UUID) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM preauthorized_enrollment_authorization_uses WHERE claim_id=$1)`, claimID).Scan(&exists); err != nil || exists {
		return claimFailure(err)
	}
	return nil
}
