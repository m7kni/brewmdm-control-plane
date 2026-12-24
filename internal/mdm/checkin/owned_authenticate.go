package checkin

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Read-only expected native postimage, over relations already opened by native
// lifecycle writes. Generation is the local UPDATE RETURNING value, never an
// inferred generation read back and promoted into a producer witness.
func recheckNativeAuthenticate(ctx context.Context, tx pgx.Tx, channel string, der []byte, generation pgtype.UUID) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return ErrUnauthenticated
	}
	var exact bool
	var now time.Time
	err = tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM mdm_devices d JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_scep_identities i USING(certificate_sha256)
 JOIN mdm_issued_profile_identities p USING(certificate_sha256)
 WHERE d.device_channel_id=$1 AND d.authentication_generation=$2
 AND i.certificate_der=$3 AND i.certificate_sha256=sha256($3::bytea)
 AND i.device_channel_id=$1 AND i.revoked_at IS NULL AND i.expires_at>clock_timestamp()
 AND (SELECT count(*) FROM mdm_certificate_auth_associations WHERE device_channel_id=$1)=1
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$1)
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=p.challenge_sha256))
 AND NOT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1 AND (enabled OR checked_out OR token_update_tally<>0 OR topic IS NOT NULL OR push_magic IS NOT NULL OR token_hex IS NOT NULL))
 AND NOT EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_enrolments e ON e.id=q.enrolment_id WHERE e.device_channel_id=$1)
 AND NOT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind IN ('bootstrap','unlock'))
 AND NOT EXISTS(SELECT 1 FROM mdm_return_to_service_plans WHERE device_channel_id=$1 AND state='approved'),clock_timestamp()`, channel, generation, der).Scan(&exact, &now)
	if err != nil {
		return err
	}
	if !exact || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return ErrUnauthenticated
	}
	return nil
}
