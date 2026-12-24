package checkin

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
)

// Record only sign-ins attached to this exact issued certificate lineage. The
// token producer has already verified the signer and locked the channel. A
// reused channel, a matching serial and a previously signed-in user are not
// proof of the current enrolment's holder.
func recordNativeAssignment(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, signer [32]byte) error {
	var generation, identity uuid.UUID
	err := tx.QueryRow(ctx, `WITH sign_ins AS (
 SELECT profile_challenge_sha256 AS challenge, oidc_identity_id FROM user_enrolment_sign_ins
 UNION ALL SELECT challenge_sha256, oidc_identity_id FROM mdm_ade_sign_in_attempts WHERE state='issued'
), candidate AS (
 SELECT d.authentication_generation AS generation, s.oidc_identity_id AS identity
 FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id)
 JOIN mdm_certificate_auth_associations a USING (device_channel_id)
 JOIN mdm_issued_profile_identities i USING (certificate_sha256)
 JOIN sign_ins s ON s.challenge=i.challenge_sha256
 WHERE e.id=$1 AND a.certificate_sha256=$2 AND d.platform='macos' AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 LIMIT 2
)
SELECT generation, identity FROM candidate WHERE (SELECT count(*) FROM candidate)=1`, enrolment, signer[:]).Scan(&generation, &identity)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return deviceassignment.RecordNativeEnrolmentTx(ctx, tx, enrolment, generation, identity)
}
