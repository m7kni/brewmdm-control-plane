package mdm

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// EnrolmentReturn identifies the checkout or retirement observed under the channel lock.
type EnrolmentReturn struct {
	Enrolment              uuid.UUID
	Generation, Retirement pgtype.UUID
	ExpiresAt              time.Time
	NeedsApproval          bool
}

// MatchesAttestedUDID checks an existing device record under the channel and
// target locks, before Authenticate creates a row or records its serial. Apple
// can attest a provisioning UDID, so the stored serial can establish a match.
func MatchesAttestedUDID(ctx context.Context, tx pgx.Tx, certificate []byte, udid string) (bool, error) {
	var matches bool
	err := tx.QueryRow(ctx, `SELECT NOT EXISTS (
 SELECT FROM mdm_acme_enrolment_attestations a
 JOIN mdm_devices d ON d.device_channel_id=$2
 WHERE a.certificate_sha256=$1 AND a.attested_udid IS NOT NULL AND a.attested_udid<>$2
 AND (NULLIF(d.serial_number,'') IS NULL OR a.attested_serial IS DISTINCT FROM d.serial_number)
 )`, certificate, udid).Scan(&matches)
	return matches, err
}

// ReadEnrolmentReturn uses the retained association, not all historical signers
// of a device. Renewal certificates belong to the same profile challenge.
// Both employee and link downloads preserve an OTA template; only direct
// issuance has an issuance receipt. A link alone supplies no holder evidence.
func ReadEnrolmentReturn(ctx context.Context, tx pgx.Tx, channel string, certificate []byte) (EnrolmentReturn, error) {
	var result EnrolmentReturn
	err := tx.QueryRow(ctx, `WITH holders AS NOT MATERIALIZED (
 SELECT profile_challenge_sha256 AS challenge,user_id FROM user_enrolment_sign_ins
 UNION ALL SELECT challenge_sha256,user_id FROM mdm_account_driven_issuances
 UNION ALL SELECT challenge_sha256,user_id FROM mdm_ade_sign_in_attempts WHERE state='issued'
 )
 SELECT e.id,d.authentication_generation,r.retirement_id,s.expires_at,
 NOT EXISTS(SELECT FROM mdm_profile_issuance_receipts WHERE challenge_sha256=i.challenge_sha256)
 AND (EXISTS(SELECT FROM mdm_identity_renewal_profiles WHERE lineage_sha256=i.challenge_sha256)
   OR EXISTS(SELECT FROM holders WHERE challenge=i.challenge_sha256))
 AND NOT COALESCE((SELECT bool_and(past.user_id IS NOT NULL AND past.user_id=incoming.user_id)
 FROM mdm_certificate_auth_associations a
 JOIN mdm_issued_profile_identities old ON old.certificate_sha256=a.certificate_sha256
 LEFT JOIN holders past ON past.challenge=old.challenge_sha256
 JOIN holders incoming ON incoming.challenge=i.challenge_sha256
 WHERE a.device_channel_id=e.device_channel_id),false)
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 LEFT JOIN mdm_retired_device_channels r USING(device_channel_id)
 JOIN mdm_scep_identities s ON s.certificate_sha256=$2
 JOIN mdm_issued_profile_identities i ON i.certificate_sha256=s.certificate_sha256
 WHERE e.device_channel_id=$1 AND e.user_channel_id IS NULL AND e.checked_out
 AND s.device_channel_id IS NULL AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
 AND NOT EXISTS(SELECT FROM mdm_ade_profile_provenance WHERE challenge_sha256=i.challenge_sha256)
 AND NOT EXISTS(SELECT FROM mdm_retired_profile_lineages WHERE challenge_sha256=i.challenge_sha256)
 AND NOT EXISTS(SELECT FROM mdm_retirement_identities WHERE certificate_sha256=$2)
 AND NOT EXISTS(SELECT FROM mdm_identity_renewal_attempts WHERE successor_sha256=$2)`, channel, certificate).Scan(&result.Enrolment, &result.Generation, &result.Retirement, &result.ExpiresAt, &result.NeedsApproval)
	if errors.Is(err, pgx.ErrNoRows) {
		return EnrolmentReturn{}, nil
	}
	return result, err
}
