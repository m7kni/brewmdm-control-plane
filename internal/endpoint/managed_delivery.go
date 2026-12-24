package endpoint

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
)

// A token with a managed delivery was minted by automatic agent rollout and
// sent to one Mac through its MDM channel (#4139). Each step that spends it
// checks the delivery again, holding the authorisation's row lock. Every other
// token has no delivery and is always admitted here.

func admitManagedDelivery(ctx context.Context, tx pgx.Tx, delivery, authorization pgtype.UUID) (bool, error) {
	if !delivery.Valid {
		return true, nil
	}
	return agentrollout.Admit(ctx, tx, uuid.UUID(delivery.Bytes), uuid.UUID(authorization.Bytes))
}

// admitManagedDeliveryClaim is admitManagedDelivery for the claim that starts an
// enrolment. The claim must also name the Mac the token was sent to. Later
// steps need no second look: the device key signs what this claim said.
func admitManagedDeliveryClaim(ctx context.Context, tx pgx.Tx, authorization preauthorizedClaimAuthorization, input PreauthorizedClaimInitiationInput) (bool, error) {
	if !authorization.managedDeliveryID.Valid {
		return true, nil
	}
	return agentrollout.AdmitClaim(ctx, tx, uuid.UUID(authorization.managedDeliveryID.Bytes), uuid.UUID(authorization.id.Bytes), input.SerialNumber, input.HardwareUUID)
}

// contestManagedDelivery records a device key presenting a delivery's token
// that another key has already used.
func contestManagedDelivery(ctx context.Context, tx pgx.Tx, authorization preauthorizedClaimAuthorization, fingerprint []byte) error {
	if !authorization.managedDeliveryID.Valid {
		return nil
	}
	var used bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM preauthorized_enrollment_authorization_uses
		WHERE authorization_id=$1 AND key_fingerprint=$2 AND consumed_at IS NOT NULL)`, authorization.id, fingerprint).Scan(&used); err != nil || used {
		return err
	}
	return agentrollout.Contest(ctx, tx, uuid.UUID(authorization.managedDeliveryID.Bytes))
}
