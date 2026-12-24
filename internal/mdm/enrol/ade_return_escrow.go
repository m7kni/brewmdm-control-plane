package enrol

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func supportsADEReturnEscrow(version string) bool {
	variant := Variant{Mode: ModeADE, Platform: PlatformIOS}
	for _, target := range variant.validationTargets() {
		target.OSVersion = version
		if version == "" || schema.Validate(schema.FamilyCheckIn, "SetBootstrapToken", target) != nil {
			return false
		}
	}
	return true
}

// Bind only the challenge just reserved by the ADE issuer. Nothing from the
// old escrow goes into a profile. An unrelated ADE enrolment still gets the
// normal profile, never the return capability.
func reserveADEReturnEscrow(ctx context.Context, tx pgx.Tx, challenge [32]byte, metadata machineinfo.Metadata) (bool, error) {
	if !supportsADEReturnEscrow(metadata.OSVersion) {
		return false, nil
	}
	tag, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs h SET successor_challenge_sha256=$1
 FROM mdm_ade_profile_provenance successor
 JOIN mdm_ade_profile_provenance predecessor USING(server_id,serial_number,claimed_udid,intended_profile_uuid)
 JOIN mdm_ade_enrolment_bridges b ON b.challenge_sha256=predecessor.challenge_sha256
 JOIN mdm_devices d ON d.device_channel_id=b.device_channel_id
 JOIN mdm_ade_bridge_authentications a ON a.challenge_sha256=b.challenge_sha256 AND a.device_channel_id=d.device_channel_id AND a.authentication_generation=d.authentication_generation
 JOIN mdm_enrolments e ON e.id=b.actual_enrolment_id AND e.device_channel_id=d.device_channel_id
 WHERE successor.challenge_sha256=$1 AND successor.reserved_at>=h.delivered_at
 AND h.mode='ade' AND h.state='delivered' AND h.expires_at>clock_timestamp() AND h.successor_challenge_sha256 IS NULL
 AND h.predecessor_ade_challenge_sha256=b.challenge_sha256 AND b.state='active'
 AND h.predecessor_certificate_sha256=b.current_certificate_sha256 AND h.device_channel_id=d.device_channel_id
 AND h.predecessor_authentication_generation=d.authentication_generation AND h.predecessor_enrolment_id=e.id
 AND e.enabled AND NOT e.checked_out AND e.ade AND e.supervised AND NOT d.shared_ipad AND d.platform='ios'`, challenge[:])
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
