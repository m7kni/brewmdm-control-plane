package checkin

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/mdm"
)

var errADEUserTokenAuthorizationUnavailable = errors.New("ADE user TokenUpdate authorization unavailable")

// The enrolment profile advertises separate device and user connections.
// Acknowledge the latter without enrolling the user for command delivery. Only the plain
// device TokenUpdate may activate the bridge, store device escrow or queue work.
func (service *PostgresService) acknowledgeADEMacUserToken(ctx context.Context, op *checkinADE, signer [32]byte, der []byte, channel mdmboundary.EnrolmentChannel, message *mdm.TokenUpdate) error {
	if op.state != "active" || channel.Type != "user" || channel.UserChannelID == "" ||
		message.Topic == "" || message.PushMagic == "" || len(message.Token) == 0 || len(message.UnlockToken) != 0 {
		return ErrUnauthenticated
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return errADEUserTokenAuthorizationUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = service.lockCheckinADE(ctx, tx, op, signer, channel.DeviceChannelID, false); err != nil {
		return adeUserTokenAuthorizationError(err)
	}
	if err = refuseUserEnrollmentNamespaceCollision(ctx, tx, channel); err != nil {
		return adeUserTokenAuthorizationError(err)
	}
	var matches bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_ade_enrolment_bridges b
 JOIN mdm_enrolments parent ON parent.id=b.actual_enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=b.device_channel_id
 JOIN mdm_scep_identities i ON i.certificate_sha256=b.current_certificate_sha256
 WHERE b.challenge_sha256=$1 AND d.device_channel_id=$2 AND d.platform='macos'
 AND i.certificate_der=$3 AND parent.topic=$4
 AND NOT EXISTS (
   SELECT 1 FROM mdm_enrolments child WHERE child.normalised_id=$5
   AND (child.device_channel_id<>$2 OR child.user_channel_id IS DISTINCT FROM $6::text
        OR child.enrolment_type<>'user' OR child.checked_out)))`,
		op.challenge[:], channel.DeviceChannelID, der, message.Topic, channel.NormalisedID, channel.UserChannelID).Scan(&matches); err != nil {
		return errADEUserTokenAuthorizationUnavailable
	}
	// Reuse the active bridge's current generation, exact signer and enabled
	// device enrolment check while holding the same locks as the device path.
	if !matches || service.adeCore.RecheckActive(ctx, tx, signer, channel.DeviceChannelID) != nil {
		return ErrUnauthenticated
	}
	if err = tx.Commit(ctx); err != nil {
		return errADEUserTokenAuthorizationUnavailable
	}
	return nil
}

func adeUserTokenAuthorizationError(err error) error {
	if errors.Is(err, mdmboundary.ErrEnrolmentFenceUnavailable) {
		return errADEUserTokenAuthorizationUnavailable
	}
	if errors.Is(err, ErrUnauthenticated) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) || errors.Is(err, mdmboundary.ErrTargetMutationSetChanged) {
		return ErrUnauthenticated
	}
	return errADEUserTokenAuthorizationUnavailable
}
