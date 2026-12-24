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
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Discovery and the locked recheck share the due predicate. Open and recent
// commands of the same type count, including enrolment and manual refresh.
// Lost Mode only yields to a newer DisableLostMode terminal transition,
// not to a replay that merely updates the result's received_at.
const dueScheduledInventory = `FROM mdm_enrolments e
 JOIN mdm_devices device ON device.device_channel_id=e.device_channel_id
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
 CROSS JOIN LATERAL (
   SELECT max(dq.updated_at) AS terminal_at FROM mdm_enrolment_queue dq
   JOIN mdm_commands dc ON dc.id=dq.command_id
   JOIN mdm_command_results disabled ON disabled.queue_id=dq.id AND disabled.enrolment_id=dq.enrolment_id AND disabled.command_id=dq.command_id
   WHERE dq.enrolment_id=e.id AND dq.state='acknowledged' AND dc.request_type='DisableLostMode' AND disabled.status='Acknowledged'
 ) exited
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
   AND e.enrolment_type IN ('device','user-enrollment-device')
   AND rights.rights_mask & $2 = $2
   AND device.platform IN ('ios','watchos','visionos','macos','tvos')
   AND device.os_version ~ '^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$'
   AND ($3 <> 'DeviceInformation' OR (device.platform <> 'tvos' AND
        (device.platform <> 'macos' OR device.os_version ~ '^(1[2-9]|[2-9][0-9]|[1-9][0-9]{2,})(\.|$)')))
   AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
   AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id AND NOT EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolments newer
     WHERE newer.device_channel_id=e.device_channel_id AND newer.user_channel_id IS NULL
       AND newer.enabled AND NOT newer.checked_out AND (newer.updated_at,newer.id)>(e.updated_at,e.id))
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
     WHERE q.enrolment_id=e.id AND c.request_type=$3
       AND (q.state IN ('queued','in_flight') OR c.created_at > $1))
   AND NOT EXISTS (SELECT 1 FROM mdm_inventory_facts lost WHERE lost.enrolment_id=e.id AND lost.request_type='DeviceInformation' AND lost.path='DeviceInformation/QueryResponses/IsMDMLostModeEnabled' AND lost.value='true'::jsonb
     AND (exited.terminal_at IS NULL OR exited.terminal_at <= lost.observed_at))
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolment_queue parked WHERE parked.enrolment_id=e.id AND parked.state='parked' AND parked.park_reason='lost-mode'
     AND (exited.terminal_at IS NULL OR exited.terminal_at <= parked.parked_at))`

type inventorySchedule struct {
	requestType, right string
	cadence            time.Duration
	batch              int
}

var deviceInformationSchedule = inventorySchedule{
	"DeviceInformation", "AllowQueryDeviceInformation",
	time.Duration(limits.DeviceInformationCadenceSeconds) * time.Second, limits.DeviceInformationSweepBatch,
}

var profileListSchedule = inventorySchedule{
	"ProfileList", "AllowInspection",
	time.Duration(limits.ProfileListCadenceSeconds) * time.Second, limits.ProfileListSweepBatch,
}

// SweepDeviceInformation queues a batch of due, full device information reads.
// A zero cadence uses the shipped default.
func SweepDeviceInformation(ctx context.Context, pool *pgxpool.Pool, now time.Time, cadence time.Duration) (int, error) {
	return deviceInformationSchedule.sweep(ctx, pool, now, cadence)
}

// SweepProfileList queues a batch of due profile lists on eligible device
// channels. A zero cadence uses the shipped default.
func SweepProfileList(ctx context.Context, pool *pgxpool.Pool, now time.Time, cadence time.Duration) (int, error) {
	return profileListSchedule.sweep(ctx, pool, now, cadence)
}

func (schedule inventorySchedule) sweep(ctx context.Context, pool *pgxpool.Pool, now time.Time, cadence time.Duration) (int, error) {
	if cadence == 0 {
		cadence = schedule.cadence
	}
	if pool == nil || now.IsZero() || cadence < 0 {
		return 0, ErrInvalidRequest
	}
	right := mdmschema.AppleAccessRightBits[schedule.right]
	if right <= 0 {
		return 0, mdmschema.ErrAccessRightUnmapped
	}
	rows, err := pool.Query(ctx, `SELECT e.id `+dueScheduledInventory+` ORDER BY e.id LIMIT $4`, now.Add(-cadence), right, schedule.requestType, schedule.batch)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, err
	}
	var count int
	var failures error
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return count, errors.Join(failures, err)
		}
		queued, err := schedule.enqueue(ctx, pool, id, now, cadence, right)
		failures = errors.Join(failures, err)
		if queued {
			count++
		}
	}
	return count, failures
}

// EnqueueScheduledDeviceInformation requests the full target-filtered query
// for one due enrolment. Queueing does not record facts.
func EnqueueScheduledDeviceInformation(ctx context.Context, pool *pgxpool.Pool, enrolment uuid.UUID, now time.Time, cadence time.Duration) (bool, error) {
	if pool == nil || enrolment == uuid.Nil || now.IsZero() || cadence <= 0 {
		return false, ErrInvalidRequest
	}
	right := mdmschema.AppleAccessRightBits[deviceInformationSchedule.right]
	if right <= 0 {
		return false, mdmschema.ErrAccessRightUnmapped
	}
	return deviceInformationSchedule.enqueue(ctx, pool, enrolment, now, cadence, right)
}

func (schedule inventorySchedule) enqueue(ctx context.Context, pool *pgxpool.Pool, enrolment uuid.UUID, now time.Time, cadence time.Duration, right int64) (bool, error) {
	queued := false
	err := storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		var rights IssuedRights
		err := tx.QueryRow(ctx, `SELECT rights.rights_kind,rights.rights_mask `+dueScheduledInventory+` AND e.id=$4`, now.Add(-cadence), right, schedule.requestType, enrolment).Scan(&rights.Kind, &rights.Mask)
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
		if rights.RefreshQueryEligibility(schedule.requestType, target) != nil {
			return nil
		}
		if schedule.requestType == "DeviceInformation" {
			// Keep the existing storage eligibility, but use the full query:
			// a storage-only reply would replace unrelated inventory facts.
			if supported, _ := StorageGigabytesSupported(target.Platform, target.OSVersion); !supported {
				return nil
			}
			if err := deviceInformationMetadata(target.Platform); err != nil {
				return err
			}
			if !informationKeySupported("DeviceCapacity", target) || !informationKeySupported("AvailableDeviceCapacity", target) {
				return nil
			}
		}
		if _, err := insertQuery(ctx, tx, enrolment, schedule.requestType, target, *rights.Mask, commandorigin.Automatic("scheduled inventory")); err != nil {
			return err
		}
		queued = true
		return nil
	})
	return queued && err == nil, err
}
