package checkin

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// An issuance belongs to its return even when the signer claims another
// channel, the attempt has expired or a different return is now pending.
func profileReturnForSigner(ctx context.Context, tx pgx.Tx, signer [32]byte) (uuid.UUID, error) {
	var receipt, id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT r.id FROM mdm_issued_profile_identities i JOIN mdm_profile_issuance_receipts r USING(challenge_sha256) WHERE i.certificate_sha256=$1`, signer[:]).Scan(&receipt)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, err
	}
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_rts_successor_handoffs WHERE profile_issuance_id=$1 AND mode='profile'`, receipt).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	return id, err
}

// The only exception to the native foreign-lineage refusal is a delivered,
// still-live approval for this exact signed device and predecessor epoch.
func (service *PostgresService) beginProfileReturn(ctx context.Context, tx pgx.Tx, channel mdmboundary.EnrolmentChannel, signer [32]byte, serial string) (uuid.UUID, error) {
	id, err := profileReturnForSigner(ctx, tx, signer)
	if err != nil {
		return uuid.Nil, err
	}
	if id == uuid.Nil {
		var pending bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_rts_successor_handoffs WHERE device_channel_id=$1 AND mode='profile' AND state IN ('queued','delivered') AND expires_at>clock_timestamp())`, channel.DeviceChannelID).Scan(&pending)
		if err != nil {
			return uuid.Nil, err
		}
		if pending {
			return uuid.Nil, ErrUnauthenticated
		}
		return uuid.Nil, nil
	}
	if service.adeCore == nil || channel.Type != "device" || channel.UserChannelID != "" || channel.DeviceChannelID != channel.NormalisedID || channel.IsUserEnrollment() {
		return uuid.Nil, ErrUnauthenticated
	}
	var bridge bool
	err = tx.QueryRow(ctx, `SELECT h.predecessor_ade_challenge_sha256 IS NOT NULL
 FROM mdm_rts_successor_handoffs h JOIN mdm_devices d ON d.device_channel_id=h.device_channel_id AND d.authentication_generation=h.predecessor_authentication_generation
 JOIN mdm_enrolments e ON e.id=h.predecessor_enrolment_id AND e.device_channel_id=d.device_channel_id AND e.normalised_id=d.device_channel_id
 JOIN mdm_certificate_auth_associations a ON a.device_channel_id=d.device_channel_id AND a.certificate_sha256=h.predecessor_certificate_sha256
 JOIN mdm_scep_identities old ON old.certificate_sha256=a.certificate_sha256 AND old.device_channel_id=d.device_channel_id
 JOIN mdm_profile_issuance_receipts r ON r.id=h.profile_issuance_id AND r.challenge_sha256=h.successor_challenge_sha256
 JOIN mdm_scep_challenges sc ON sc.digest=r.challenge_sha256 AND sc.consumed_at>=h.delivered_at
 JOIN mdm_issued_profile_identities i ON i.challenge_sha256=r.challenge_sha256 AND i.certificate_sha256=$3
 JOIN mdm_scep_identities s ON s.certificate_sha256=i.certificate_sha256 AND s.device_channel_id IS NULL
 JOIN mdm_issued_profile_rights rights ON rights.challenge_sha256=r.challenge_sha256 AND rights.rights_mask=h.successor_rights_mask
 WHERE h.id=$1 AND h.device_channel_id=$2 AND h.mode='profile' AND h.state='delivered' AND h.profile_auth_generation IS NULL
 AND d.serial_number=$4 AND d.platform='ios' AND d.model_family IN ('iPhone','iPad') AND NOT d.shared_ipad
 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.supervised AND e.ade=(h.predecessor_ade_challenge_sha256 IS NOT NULL)
 AND old.revoked_at IS NULL AND s.revoked_at IS NULL AND clock_timestamp()<least(h.expires_at,r.expires_at,s.expires_at)
 AND NOT EXISTS(SELECT 1 FROM mdm_certificate_auth_associations x WHERE x.device_channel_id=d.device_channel_id AND x.certificate_sha256<>a.certificate_sha256)
 AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities other WHERE other.challenge_sha256=r.challenge_sha256 AND other.certificate_sha256<>$3)
 AND NOT EXISTS(SELECT 1 FROM mdm_ade_profile_provenance WHERE challenge_sha256=r.challenge_sha256)
 AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow WHERE handoff_id=h.id)
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=d.device_channel_id)
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=r.challenge_sha256)
 FOR UPDATE OF h`, id, channel.DeviceChannelID, signer[:], serial).Scan(&bridge)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrUnauthenticated
	}
	if err != nil {
		return uuid.Nil, err
	}
	if bridge {
		if err = service.adeCore.SupersedeForProfileReturn(ctx, tx, id, channel.DeviceChannelID, signer); err != nil {
			return uuid.Nil, err
		}
	}
	return id, nil
}

func bindProfileReturn(ctx context.Context, tx pgx.Tx, id uuid.UUID, signer [32]byte, generation pgtype.UUID) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs h SET profile_auth_generation=$2,successor_certificate_sha256=$3
 WHERE id=$1 AND state='delivered' AND profile_auth_generation IS NULL AND expires_at>clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE device_channel_id=h.device_channel_id AND state='active')`, id, generation, signer[:])
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnauthenticated
	}
	return nil
}

// Later routine token refreshes do not consume the approval again. Before
// completion the exact generation, signer, enrolment and issued rights must
// all agree with this transaction's first TokenUpdate.
func completeProfileReturn(ctx context.Context, tx pgx.Tx, signer [32]byte, enrolment uuid.UUID, first bool) error {
	id, err := profileReturnForSigner(ctx, tx, signer)
	if err != nil || id == uuid.Nil {
		return err
	}
	var state string
	err = tx.QueryRow(ctx, `SELECT h.state FROM mdm_rts_successor_handoffs h JOIN mdm_devices d ON d.device_channel_id=h.device_channel_id AND d.authentication_generation=h.profile_auth_generation
 JOIN mdm_enrolments e ON e.device_channel_id=d.device_channel_id AND e.id=h.predecessor_enrolment_id
 JOIN mdm_issued_access_rights a ON a.enrolment_id=e.id AND a.rights_mask=h.successor_rights_mask
 WHERE h.id=$1 AND e.id=$2 AND e.enabled AND NOT e.ade AND NOT e.checked_out AND e.normalised_id=d.device_channel_id
 AND NOT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE device_channel_id=d.device_channel_id AND state='active')
 AND (h.state='completed' OR h.successor_certificate_sha256=$3) FOR UPDATE OF h`, id, enrolment, signer[:]).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthenticated
	}
	if err != nil {
		return err
	}
	if state == "completed" && !first {
		return nil
	}
	if state != "delivered" || !first {
		return ErrUnauthenticated
	}
	tag, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs SET state='completed',terminal_at=clock_timestamp(),successor_authentication_generation=profile_auth_generation WHERE id=$1 AND state='delivered' AND expires_at>clock_timestamp()`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnauthenticated
	}
	return nil
}
