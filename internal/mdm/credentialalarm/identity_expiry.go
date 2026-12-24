package credentialalarm

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

const currentIdentityExpiry = `
 FROM mdm_enrolments e
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_scep_identities i USING(certificate_sha256,device_channel_id)
 JOIN mdm_issued_profile_identities p USING(certificate_sha256)
 WHERE e.user_channel_id IS NULL AND NOT e.checked_out AND i.revoked_at IS NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages r WHERE r.challenge_sha256=p.challenge_sha256)
 AND (i.expires_at <= $1 OR EXISTS (
 SELECT 1 FROM mdm_identity_renewal_attempts attempt
 JOIN mdm_enrolment_queue q ON q.enrolment_id=attempt.enrolment_id AND q.command_id=attempt.command_id
 JOIN mdm_commands c ON c.id=attempt.command_id
 WHERE attempt.enrolment_id=e.id AND attempt.predecessor_sha256=i.certificate_sha256
 AND (q.state IN ('failed','parked') OR (q.state IN ('queued','in_flight','acknowledged') AND c.expires_at <= $2))))`

// ReportIdentityCertificateExpiry feeds current MDM identities into the same
// alarm and notification as device-reported certificates. It does not wait
// for inventory, which cannot report reliably as the identity stops working.
// A failed replacement or an offer that times out without adoption can warn
// ahead of the fleet window, but only while its predecessor is still current.
func ReportIdentityCertificateExpiry(ctx context.Context, pool *pgxpool.Pool, settings *runtimesettings.Store, threshold runtimesettings.FleetCertificateExpiryThreshold, publisher Publisher) (int, error) {
	return reportCertificates(ctx, pool, settings, threshold, publisher, identityCertificates)
}

var identityCertificates = certificateSource{
	due: func(ctx context.Context, tx pgx.Tx, now, until time.Time) ([]fleetCertificateCandidate, error) {
		rows, err := tx.Query(ctx, `SELECT e.id,e.device_channel_id,encode(i.certificate_sha256,'hex')`+currentIdentityExpiry+`
 AND NOT EXISTS(SELECT 1 FROM mdm_device_certificate_expiry_alarms alarm
 WHERE alarm.enrolment_id=e.id AND alarm.fingerprint=encode(i.certificate_sha256,'hex'))
 ORDER BY i.expires_at,e.id LIMIT $3`, until, now, inventory.CertificateAlarmBatch())
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, scanCertificateCandidate)
	},
	claim: func(ctx context.Context, tx pgx.Tx, candidates []fleetCertificateCandidate, ids []uuid.UUID, now, until time.Time) ([]uuid.UUID, error) {
		enrolments, channels, fingerprints := candidateColumns(candidates)
		rows, err := tx.Query(ctx, `INSERT INTO mdm_device_certificate_expiry_alarms(id,enrolment_id,fingerprint,expires_at,transition,recorded_at)
 SELECT wanted.id,due.enrolment_id,due.fingerprint,due.expires_at,due.transition,$2 FROM (
   SELECT e.id AS enrolment_id,e.device_channel_id,encode(i.certificate_sha256,'hex') AS fingerprint,i.expires_at,
   CASE WHEN i.expires_at <= $2 THEN 'expired' ELSE 'expiring' END AS transition`+currentIdentityExpiry+`
   AND e.id=ANY($3::uuid[])) due
 JOIN unnest($3::uuid[],$4::text[],$5::text[],$6::uuid[]) AS wanted(enrolment_id,channel,fingerprint,id)
   ON wanted.enrolment_id=due.enrolment_id AND wanted.channel=due.device_channel_id AND wanted.fingerprint=due.fingerprint
 ON CONFLICT (enrolment_id,fingerprint) DO NOTHING RETURNING id`, until, now, enrolments, channels, fingerprints, ids)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	},
}
