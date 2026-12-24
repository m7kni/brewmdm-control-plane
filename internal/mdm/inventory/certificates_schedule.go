package inventory

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmplatform "github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const certificateListRequest = "CertificateList"

// dueCertificateInventory selects current device-channel enrolments of a
// supported platform whose issued rights include AllowInspection, User Enrollment
// included (Apple answers it with the managed certificates only). An open
// CertificateList suppresses another; so does one newer than the cadence,
// unless a certificate profile was installed after it was asked. Known Lost
// Mode suppresses the query as it does the other scheduled inventory.
const dueCertificateInventory = `FROM mdm_enrolments e
 JOIN mdm_enrolment_validation_target target ON target.enrolment_id=e.id
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type IN ('device','user-enrollment-device')
   AND target.platform IN ('macos','ios','tvos','watchos','visionos') AND target.os_version IS NOT NULL
   AND rights.rights_mask & $2 = $2
   AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolments newer
     WHERE newer.device_channel_id=e.device_channel_id AND newer.user_channel_id IS NULL
       AND newer.enabled AND NOT newer.checked_out AND (newer.updated_at,newer.id)>(e.updated_at,e.id))
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
     WHERE q.enrolment_id=e.id AND c.request_type=$3
       AND (q.state IN ('queued','in_flight')
         OR (c.created_at > $1 AND c.created_at >= COALESCE((SELECT req.requested_at FROM mdm_certificate_inventory_requests req WHERE req.enrolment_id=e.id),'-infinity'::timestamptz))))
   AND NOT EXISTS (SELECT 1 FROM mdm_inventory_facts lost WHERE lost.enrolment_id=e.id AND lost.request_type='DeviceInformation' AND lost.path='DeviceInformation/QueryResponses/IsMDMLostModeEnabled' AND lost.value='true'::jsonb
     AND NOT EXISTS (SELECT 1 FROM mdm_command_results disabled JOIN mdm_commands dc ON dc.id=disabled.command_id WHERE disabled.enrolment_id=e.id AND dc.request_type='DisableLostMode' AND disabled.status='Acknowledged' AND disabled.received_at > lost.observed_at))
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolment_queue parked WHERE parked.enrolment_id=e.id AND parked.state='parked' AND parked.park_reason='lost-mode'
     AND parked.parked_at > COALESCE((SELECT max(r.received_at) FROM mdm_command_results r WHERE r.enrolment_id=e.id AND r.status='Acknowledged'),'-infinity'::timestamptz))`

// CertificateListCadence is the shipped interval between scheduled
// CertificateList queries of one enrolment.
func CertificateListCadence() time.Duration {
	return time.Duration(limits.CertificateListCadenceSeconds) * time.Second
}

// SweepCertificateInventory queues CertificateList on every due enrolment, at
// most one sweep batch. cadence is the interval the caller applies; zero or
// less means the shipped default.
func SweepCertificateInventory(ctx context.Context, pool *pgxpool.Pool, now time.Time, cadence time.Duration) (int, error) {
	if pool == nil {
		return 0, errors.New("certificate inventory pool is unavailable")
	}
	if cadence <= 0 {
		cadence = CertificateListCadence()
	}
	right := mdmschema.AppleAccessRightBits["AllowInspection"]
	if right <= 0 {
		return 0, mdmschema.ErrAccessRightUnmapped
	}
	rows, err := pool.Query(ctx, `SELECT e.id `+dueCertificateInventory+` ORDER BY e.id LIMIT $4`, now.Add(-cadence), right, certificateListRequest, limits.CertificateListSweepBatch)
	if err != nil {
		return 0, err
	}
	enrolments, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, err
	}
	count := 0
	var failures error
	for _, id := range enrolments {
		if err := ctx.Err(); err != nil {
			return count, errors.Join(failures, err)
		}
		queued, err := EnqueueScheduledCertificateList(ctx, pool, id, now, cadence)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		if queued {
			count++
		}
	}
	return count, failures
}

// EnqueueScheduledCertificateList queues one due CertificateList. An
// enrolment that is no longer due or eligible returns false, not an error.
func EnqueueScheduledCertificateList(ctx context.Context, pool *pgxpool.Pool, enrolment uuid.UUID, now time.Time, cadence time.Duration) (bool, error) {
	if pool == nil || enrolment == uuid.Nil {
		return false, nil
	}
	if cadence <= 0 {
		cadence = CertificateListCadence()
	}
	rightBit := mdmschema.AppleAccessRightBits["AllowInspection"]
	if rightBit <= 0 {
		return false, mdmschema.ErrAccessRightUnmapped
	}
	queued := false
	err := storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Discovery is only a hint: under the lifecycle lock recheck due state,
		// issued rights and the persisted target before authoring the command.
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		var rights int64
		err := tx.QueryRow(ctx, `SELECT rights.rights_mask `+dueCertificateInventory+` AND e.id=$4`, now.Add(-cadence), rightBit, certificateListRequest, enrolment).Scan(&rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !mdmplatform.Known(target.Platform) {
			return nil
		}
		right, err := mdmschema.RequiredAccessRight(certificateListRequest, target)
		if err != nil || right != "AllowInspection" || !mdmschema.AllowsAccessRight(rights, right) {
			return nil
		}
		commandID, queueID, commandUUID := uuid.New(), uuid.New(), uuid.NewString()
		raw, err := queryCommand(commandUUID, certificateListRequest, target, rights)
		if err != nil {
			return err
		}
		var position int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&position); err != nil {
			return err
		}
		ttl := time.Duration(limits.CertificateListCommandTTLSeconds) * time.Second
		if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("scheduled certificates"), commandID, commandUUID, certificateListRequest, raw, now.Add(ttl)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,$4,'queued')`, queueID, enrolment, commandID, position); err != nil {
			return err
		}
		queued = true
		return nil
	})
	return queued && err == nil, err
}

// RequestCertificateInventory marks the enrolment due for a CertificateList
// at the next sweep, whatever the cadence. The command-result transaction
// calls it when a device acknowledges a profile that carries a certificate.
func RequestCertificateInventory(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, at time.Time) error {
	_, err := tx.Exec(ctx, `
INSERT INTO mdm_certificate_inventory_requests (enrolment_id, requested_at) VALUES ($1,$2)
ON CONFLICT (enrolment_id) DO UPDATE SET requested_at=GREATEST(mdm_certificate_inventory_requests.requested_at, EXCLUDED.requested_at)`, enrolmentID, at)
	return err
}
