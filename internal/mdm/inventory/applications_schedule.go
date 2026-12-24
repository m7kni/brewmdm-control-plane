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

type scheduledQuery string

const (
	scheduledApplications scheduledQuery = "InstalledApplicationList"
	scheduledSecurityInfo scheduledQuery = "SecurityInfo"
)

func (query scheduledQuery) requiredRight() string {
	switch query {
	case scheduledApplications:
		return "AllowQueryApplications"
	case scheduledSecurityInfo:
		return "AllowQuerySecurity"
	default:
		return ""
	}
}

// dueInventory selects current device enrolments, never User Enrollment.
// Macs are due for InstalledApplicationList only: their security evidence has
// the FileVault path.
// An open query or one within its cadence suppresses another of the same type.
// Known Lost Mode (a positive report or a park after the last acknowledgement)
// suppresses both scheduled queries until newer evidence clears it.
const dueInventory = `FROM mdm_enrolments e
 JOIN mdm_enrolment_validation_target target ON target.enrolment_id=e.id
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
   AND (target.platform IN ('ios','tvos','watchos','visionos') OR ($3='InstalledApplicationList' AND target.platform='macos'))
   AND target.os_version IS NOT NULL AND target.enrollment IN ('device','supervised')
   AND rights.rights_mask & $2 = $2
   AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolments newer
     WHERE newer.device_channel_id=e.device_channel_id AND newer.user_channel_id IS NULL
       AND newer.enabled AND NOT newer.checked_out AND (newer.updated_at,newer.id)>(e.updated_at,e.id))
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
     WHERE q.enrolment_id=e.id AND c.request_type=$3
       AND (q.state IN ('queued','in_flight') OR c.created_at > $1))
   AND NOT EXISTS (SELECT 1 FROM mdm_inventory_facts lost WHERE lost.enrolment_id=e.id AND lost.request_type='DeviceInformation' AND lost.path='DeviceInformation/QueryResponses/IsMDMLostModeEnabled' AND lost.value='true'::jsonb
     AND NOT EXISTS (SELECT 1 FROM mdm_command_results disabled JOIN mdm_commands dc ON dc.id=disabled.command_id WHERE disabled.enrolment_id=e.id AND dc.request_type='DisableLostMode' AND disabled.status='Acknowledged' AND disabled.received_at > lost.observed_at))
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolment_queue parked WHERE parked.enrolment_id=e.id AND parked.state='parked' AND parked.park_reason='lost-mode'
     AND parked.parked_at > COALESCE((SELECT max(r.received_at) FROM mdm_command_results r WHERE r.enrolment_id=e.id AND r.status='Acknowledged'),'-infinity'::timestamptz))`

// InstalledApplicationsCadence is the shipped interval between scheduled
// InstalledApplicationList queries of one enrolment.
func InstalledApplicationsCadence() time.Duration { return limits.cadence() }

// SecurityInfoCadence is the shipped interval between scheduled SecurityInfo
// queries of one enrolment.
func SecurityInfoCadence() time.Duration { return limits.securityInfoCadence() }

// defaultCadence is the shipped interval for the query.
func (query scheduledQuery) defaultCadence() time.Duration {
	if query == scheduledSecurityInfo {
		return limits.securityInfoCadence()
	}
	return limits.cadence()
}

// SweepInstalledApplications asks for all installed apps on due Mac, iPhone,
// iPad, Apple TV, Apple Watch and Apple Vision device enrolments that have the
// issued AllowQueryApplications right, at the shipped interval.
func SweepInstalledApplications(ctx context.Context, pool *pgxpool.Pool, now time.Time) (int, error) {
	return SweepInstalledApplicationsEvery(ctx, pool, now, 0)
}

// SweepInstalledApplicationsEvery is SweepInstalledApplications at the interval
// the caller applies; zero or less means the shipped default.
func SweepInstalledApplicationsEvery(ctx context.Context, pool *pgxpool.Pool, now time.Time, cadence time.Duration) (int, error) {
	return sweepScheduledInventory(ctx, pool, now, scheduledApplications, cadence)
}

// SweepIOSSecurityInfo schedules the passcode fallback on due iPhone, iPad,
// Apple TV, Apple Watch and Apple Vision device enrolments with AllowQuerySecurity, independently of FileVault.
func SweepIOSSecurityInfo(ctx context.Context, pool *pgxpool.Pool, now time.Time) (int, error) {
	return SweepIOSSecurityInfoEvery(ctx, pool, now, 0)
}

// SweepIOSSecurityInfoEvery is SweepIOSSecurityInfo at the interval the caller
// applies; zero or less means the shipped default.
func SweepIOSSecurityInfoEvery(ctx context.Context, pool *pgxpool.Pool, now time.Time, cadence time.Duration) (int, error) {
	return sweepScheduledInventory(ctx, pool, now, scheduledSecurityInfo, cadence)
}

func sweepScheduledInventory(ctx context.Context, pool *pgxpool.Pool, now time.Time, query scheduledQuery, cadence time.Duration) (int, error) {
	if pool == nil {
		return 0, errors.New("scheduled inventory pool is unavailable")
	}
	if cadence <= 0 {
		cadence = query.defaultCadence()
	}
	right := mdmschema.AppleAccessRightBits[query.requiredRight()]
	if right <= 0 {
		return 0, mdmschema.ErrAccessRightUnmapped
	}
	rows, err := pool.Query(ctx, `SELECT e.id `+dueInventory+` ORDER BY e.id LIMIT $4`, now.Add(-cadence), right, string(query), limits.InstalledApplicationsSweepBatch)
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
		queued, err := enqueueScheduledInventory(ctx, pool, id, now, query, cadence)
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

// EnqueueScheduledInstalledApplications queues one due inventory request. A
// device that is no longer due or eligible returns false, not an error.
func EnqueueScheduledInstalledApplications(ctx context.Context, pool *pgxpool.Pool, enrolment uuid.UUID, now time.Time) (bool, error) {
	return EnqueueScheduledInstalledApplicationsEvery(ctx, pool, enrolment, now, 0)
}

// EnqueueScheduledInstalledApplicationsEvery is
// EnqueueScheduledInstalledApplications at the interval the caller applies;
// zero or less means the shipped default.
func EnqueueScheduledInstalledApplicationsEvery(ctx context.Context, pool *pgxpool.Pool, enrolment uuid.UUID, now time.Time, cadence time.Duration) (bool, error) {
	return enqueueScheduledInventory(ctx, pool, enrolment, now, scheduledApplications, cadence)
}

func enqueueScheduledInventory(ctx context.Context, pool *pgxpool.Pool, enrolment uuid.UUID, now time.Time, query scheduledQuery, cadence time.Duration) (bool, error) {
	if pool == nil || enrolment == uuid.Nil {
		return false, nil
	}
	if cadence <= 0 {
		cadence = query.defaultCadence()
	}
	rightBit := mdmschema.AppleAccessRightBits[query.requiredRight()]
	if rightBit <= 0 {
		return false, mdmschema.ErrAccessRightUnmapped
	}
	queued := false
	err := storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Discovery is only a hint. Under the lifecycle lock recheck due state,
		// issued rights, and the persisted target before authoring either command.
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		var rights int64
		err := tx.QueryRow(ctx, `SELECT rights.rights_mask `+dueInventory+` AND e.id=$4`, now.Add(-cadence), rightBit, string(query), enrolment).Scan(&rights)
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
		mac := query == scheduledApplications && target.Platform == mdmplatform.MacOS
		if (!mac && !mdmplatform.Mobile(target.Platform)) || (target.Enrollment != "supervised" && target.Enrollment != "device") {
			return nil
		}
		requestType := string(query)
		right, err := mdmschema.RequiredAccessRight(requestType, target)
		if err != nil || right != query.requiredRight() || !mdmschema.AllowsAccessRight(rights, right) {
			return nil
		}
		commandID, queueID, commandUUID := uuid.New(), uuid.New(), uuid.NewString()
		raw, err := queryCommand(commandUUID, requestType, target, rights)
		if err != nil {
			return err
		}
		var position int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&position); err != nil {
			return err
		}
		if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("scheduled inventory"), commandID, commandUUID, requestType, raw, now.Add(limits.commandTTL())); err != nil {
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
