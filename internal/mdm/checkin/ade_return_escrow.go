package checkin

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// A delivered return is not an ordinary first enrolment. Only the issued
// successor, after its own TokenUpdate activated the bridge, can finish it.
// Authenticate already removed the former channel escrow. Never open or
// copy a predecessor token into the new authentication generation.
func completeADEReturnEscrow(ctx context.Context, tx pgx.Tx, p *preparedBootstrap, der []byte) error {
	channel := p.bundle.channel.DeviceChannelID
	var id pgtype.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_rts_successor_handoffs WHERE device_channel_id=$1 AND state='delivered' FOR UPDATE`, channel).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if p.bundle.channel.NormalisedID != channel || p.bundle.channel.Type != "device" || p.bundle.token.present {
		return ErrUnauthenticated
	}
	target, err := mdmdb.New(tx).GetMDMReturnToServiceSigner(ctx, mdmdb.GetMDMReturnToServiceSignerParams{DeviceChannelID: channel, CertificateSha256: p.bundle.signer[:], CertificateDer: der})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthenticated
	}
	if err != nil {
		return err
	}
	if !rtsEligible(target) {
		return ErrUnauthenticated
	}
	// Use the immutable replacement event rather than assuming that a matching
	// UDID, or even a later enrolment of that UDID, identifies the successor.
	tag, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs h
 SET state='completed',terminal_at=clock_timestamp(),successor_certificate_sha256=$3,
     successor_authentication_generation=d.authentication_generation
 FROM mdm_devices d
 JOIN mdm_ade_bridge_authentications a USING(device_channel_id,authentication_generation)
 JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256,device_channel_id)
 JOIN mdm_ade_bridge_events e ON e.successor_challenge_sha256=b.challenge_sha256 AND e.kind='superseded' AND e.reason='replacement'
 JOIN mdm_ade_bridge_authentications old ON old.challenge_sha256=e.challenge_sha256 AND old.device_channel_id=e.device_channel_id
 WHERE h.id=$1 AND h.mode='ade' AND h.state='delivered' AND h.expires_at>clock_timestamp()
 AND h.device_channel_id=$2 AND d.device_channel_id=$2 AND e.device_channel_id=$2
 AND h.predecessor_enrolment_id=e.actual_enrolment_id AND h.predecessor_ade_challenge_sha256=e.challenge_sha256
 AND h.predecessor_authentication_generation=old.authentication_generation AND h.predecessor_certificate_sha256=e.current_certificate_sha256
 AND e.occurred_at>=h.delivered_at AND h.successor_challenge_sha256=b.challenge_sha256
 AND b.state='active' AND b.actual_enrolment_id=$4 AND b.current_certificate_sha256=$3 AND a.certificate_sha256=$3
 AND (h.successor_certificate_sha256 IS NULL OR h.successor_certificate_sha256=$3)
 AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow WHERE handoff_id=h.id)`, id, channel, p.bundle.signer[:], target.ID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 || !p.valid(ctx) {
		return ErrUnauthenticated
	}
	return recheckEscrowSigner(ctx, tx, &p.preparedEscrow, der, true)
}
