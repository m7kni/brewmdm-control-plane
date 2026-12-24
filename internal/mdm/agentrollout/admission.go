package agentrollout

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// The endpoint package calls these functions inside its own enrolment
// transactions, holding the row lock of the token's authorisation. They then
// lock the delivery, always in that order.

const newestAuthorisationSQL = `SELECT token.id FROM preauthorized_enrollment_authorizations token WHERE token.managed_delivery_id=$1 ORDER BY token.created_at DESC,token.id DESC LIMIT 1`

// Admit reports whether a delivery's token may still be used: the delivery is
// waiting for its agent, this is its newest token, and the Mac still qualifies.
// A Mac that no longer does closes the delivery with the reason, which the
// caller must commit along with its refusal.
func Admit(ctx context.Context, tx pgx.Tx, deliveryID, authorizationID uuid.UUID) (bool, error) {
	current, err := scanDelivery(tx.QueryRow(ctx, lockDeliverySQL, deliveryID))
	if errors.Is(err, pgx.ErrNoRows) {
		// The enrolment, and its deliveries with it, was deleted.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if current.state != StateDelivered {
		return false, nil
	}
	var newest uuid.UUID
	if err := tx.QueryRow(ctx, newestAuthorisationSQL, deliveryID).Scan(&newest); err != nil {
		return false, err
	}
	if newest != authorizationID {
		return false, nil
	}
	reason, err := readReason(ctx, tx, endedReasonSQL, deliveryID)
	if err != nil || reason == "" {
		return err == nil, err
	}
	return false, closeNow(ctx, tx, current, reason)
}

// A Mac checks in to MDM with its hardware UUID as its UDID, and that UDID is
// the channel of a device enrolment. MDM may write it in capitals. The serial
// number comes from the same check-in. A Mac with no serial number on record
// matches nothing.
const sameMacSQL = `SELECT COALESCE(d.serial_number=$2::text AND lower(e.device_channel_id)=$3::text,false)
 FROM mdm_agent_rollout_deliveries delivery JOIN mdm_enrolments e ON e.id=delivery.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE delivery.id=$1`

// AdmitClaim is Admit for the claim that starts an enrolment. The agent must
// name the Mac the token was sent to. Another Mac, or an agent too old to say,
// closes the delivery before anything is reserved. The values are what the agent
// reports, so this catches a copied token but does not prove the hardware.
func AdmitClaim(ctx context.Context, tx pgx.Tx, deliveryID, authorizationID uuid.UUID, serialNumber, hardwareUUID string) (bool, error) {
	admitted, err := Admit(ctx, tx, deliveryID, authorizationID)
	if err != nil || !admitted {
		return false, err
	}
	var same bool
	if err := tx.QueryRow(ctx, sameMacSQL, deliveryID, serialNumber, hardwareUUID).Scan(&same); err != nil || same {
		return same, err
	}
	current, err := scanDelivery(tx.QueryRow(ctx, lockDeliverySQL, deliveryID))
	if err != nil {
		return false, err
	}
	return false, closeNow(ctx, tx, current, reasonDeviceMismatch)
}

// AdmitCompletion is Admit for the step that creates the agent's device. It
// first takes the Mac's channel, without waiting, so no other link to this Mac
// can appear before the caller commits. A busy channel is an error: the caller
// rolls back and the agent tries again.
func AdmitCompletion(ctx context.Context, tx pgx.Tx, deliveryID, authorizationID uuid.UUID) (bool, error) {
	var channel string
	err := tx.QueryRow(ctx, `SELECT e.device_channel_id FROM mdm_agent_rollout_deliveries delivery JOIN mdm_enrolments e ON e.id=delivery.enrolment_id WHERE delivery.id=$1`, deliveryID).Scan(&channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := mdmboundary.LockCorrelationChange(ctx, tx, channel, nil); err != nil {
		return false, err
	}
	return Admit(ctx, tx, deliveryID, authorizationID)
}

// Contest records that a second device key presented a delivery's token after
// the first had used it. The group page shows it, because only one of them can
// be the Mac the token was sent to.
func Contest(ctx context.Context, tx pgx.Tx, deliveryID uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_agent_rollout_deliveries SET contested_at=COALESCE(contested_at,clock_timestamp()) WHERE id=$1`, deliveryID)
	return err
}

// PlacementRefused closes a delivery whose target group cannot take a new
// agent without a person deciding.
func PlacementRefused(ctx context.Context, tx pgx.Tx, deliveryID uuid.UUID) error {
	current, err := scanDelivery(tx.QueryRow(ctx, lockDeliverySQL, deliveryID))
	if err != nil {
		return err
	}
	return closeNow(ctx, tx, current, reasonPlacementRefused)
}

func closeNow(ctx context.Context, tx pgx.Tx, current delivery, reason string) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	return closeDelivery(ctx, tx, current, reason, now)
}

const bindSQL = `INSERT INTO mdm_correlation_resolutions(id,device_channel_id,agent_device_id,resolution,actor_user_id,managed_delivery_id,idempotency_digest,created_at)
 SELECT $1,e.device_channel_id,$2,'bind',token.minted_by_user_id,delivery.id,$3,$4
 FROM mdm_agent_rollout_deliveries delivery JOIN mdm_enrolments e ON e.id=delivery.enrolment_id
 JOIN preauthorized_enrollment_authorizations token ON token.managed_delivery_id=delivery.id AND token.id=$5 WHERE delivery.id=$6`

// Enrolled ends a delivery with the device its agent became, and links that
// device to the Mac the token was sent to. The link still has to match: the
// correlation pass confirms it once the agent reports the Mac's own serial
// number, model and macOS version. The caller holds AdmitCompletion's locks and has
// created endpoint in this transaction.
func Enrolled(ctx context.Context, tx pgx.Tx, deliveryID, authorizationID, endpoint uuid.UUID) error {
	current, err := scanDelivery(tx.QueryRow(ctx, lockDeliverySQL, deliveryID))
	if err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE mdm_agent_rollout_deliveries SET state='enrolled',endpoint_id=$2,settled_at=$3 WHERE id=$1 AND state='delivered'`, deliveryID, endpoint, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	digest := sha256.Sum256(append([]byte("brewmdm.agent-rollout.bind/v1\x00"), deliveryID[:]...))
	if tag, err = tx.Exec(ctx, bindSQL, uuid.New(), endpoint, digest[:], now, authorizationID, deliveryID); err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind) VALUES('correlation_resolution')`); err != nil {
		return err
	}
	entry, err := audit.NewMDMAgentRolloutDeliverySettled(current.fact(now), StateEnrolled, endpoint)
	if err != nil {
		return err
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}
