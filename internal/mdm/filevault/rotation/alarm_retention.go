package rotation

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// The alarm carries no escrow identity. Protect every legal interval-derived
// due instant of every current or unresolved referenced generation, including
// inactive devices and withdrawn schedules. Calendar arithmetic matches the
// scheduler in UTC, independently of the connection's timezone. A future
// narrowing of legal intervals needs an explicit historical-dedupe migration.
const protectingEscrow = `SELECT 1 FROM mdm_filevault_prk_escrow p
 CROSS JOIN generate_series($2::integer,$3::integer) AS months(value)
 WHERE p.device_channel_id=a.device_channel_id
 AND (p.state='current' OR EXISTS (
  SELECT 1 FROM mdm_filevault_rotations r
  WHERE r.device_channel_id=p.device_channel_id AND r.from_escrow_id=p.id
  AND r.state IN ('queued','in_flight','awaiting_confirmation','unknown_outcome')))
 AND a.due_at=(p.accepted_at AT TIME ZONE 'UTC' + make_interval(months => months.value)) AT TIME ZONE 'UTC'`

const retentionCutoff = `a.recorded_at < ((clock_timestamp() AT TIME ZONE 'UTC') - make_interval(days => $1)) AT TIME ZONE 'UTC'`

// obsoleteAlarm is the authoritative verdict the custody-locked DELETE
// rechecks.
const obsoleteAlarm = retentionCutoff + `
 AND NOT EXISTS (
 ` + protectingEscrow + `)`

// retentionWindow is the next page of claims older than the retention window
// after the cursor, in index order, each with the same protection test as
// obsoleteAlarm. A null cursor starts before every claim: recorded_at is
// finite and id is never the nil UUID. The window is bounded, so claims that
// stay protected cost each pass at most one window rather than a rescan of
// the whole retained history. The protection test is a per-claim LATERAL
// probe, so it reads only the claim's own device escrows by index instead of
// hashing every protecting escrow in the fleet. $1 is the cutoff, computed by
// the database with obsoleteAlarm's expression just before the window and
// passed as a value, so it bounds the index range (and the planner sees it)
// instead of filtering every recent claim after the cursor. It can only be
// earlier than the DELETE's own cutoff, which rechecks every selected claim.
const retentionWindow = `SELECT a.id,a.device_channel_id,a.recorded_at,protection.hit IS NULL
 FROM mdm_filevault_rotation_alarms a
 LEFT JOIN LATERAL (` + protectingEscrow + ` LIMIT 1) AS protection(hit) ON true
 WHERE a.recorded_at < $1::timestamptz
 AND (a.recorded_at,a.id) > (coalesce($4::timestamptz,'-infinity'),coalesce($5::uuid,'00000000-0000-0000-0000-000000000000'))
 ORDER BY a.recorded_at,a.id LIMIT $6`

// retentionScanRows bounds the claims one pass examines: twice the deletion
// bound, so a pass can still delete a full bound behind protected claims and
// otherwise always advances past at least a bound of them.
func retentionScanRows(limits adminapi.FileVaultRotationLimits) int64 {
	return 2 * limits.AlarmRetentionBound()
}

// pruneAlarms selects a bounded advisory page, releases the scan connection,
// then rechecks each device under the same custody lock as raises and escrow
// transitions. Only selected IDs can be deleted: concurrent passes cannot
// expand the row budget. No transaction spans the fleet and no admin pool is
// used. Protected rows are filtered before the deletion bound so they cannot
// starve cleanup, and the pass resumes from a durable cursor so they are not
// rescanned on every tick. A pass that reaches the end of the old claims
// without filling the bound resets the cursor, so a claim whose protection
// ends behind the cursor is deleted on the next cycle. Claims cross the
// retention window in recorded_at order, so none appears behind the cursor.
func pruneAlarms(ctx context.Context, pool *pgxpool.Pool, limits adminapi.FileVaultRotationLimits) (int64, error) {
	minimum, maximum := limits.IntervalMonthsBounds()
	var cursorAt *time.Time
	var cursorID *uuid.UUID
	var cutoff time.Time
	err := pool.QueryRow(ctx, `SELECT recorded_at,alarm_id,((clock_timestamp() AT TIME ZONE 'UTC') - make_interval(days => $1)) AT TIME ZONE 'UTC' FROM mdm_filevault_rotation_alarm_retention_cursor WHERE singleton`, limits.AlarmRetentionDays()).Scan(&cursorAt, &cursorID, &cutoff)
	if err != nil {
		// The schema seeds the singleton; a missing row is a fault, not the start.
		return 0, err
	}
	window := retentionScanRows(limits)
	rows, err := pool.Query(ctx, retentionWindow, cutoff, minimum, maximum, cursorAt, cursorID, window)
	if err != nil {
		return 0, err
	}
	ids := map[string][]uuid.UUID{}
	var devices []string
	var selected, examined int64
	var lastAt time.Time
	var lastID uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		var device string
		var recordedAt time.Time
		var obsolete bool
		if err = rows.Scan(&id, &device, &recordedAt, &obsolete); err != nil {
			rows.Close()
			return 0, err
		}
		examined++
		lastAt, lastID = recordedAt, id
		if !obsolete {
			continue
		}
		if _, ok := ids[device]; !ok {
			devices = append(devices, device)
		}
		ids[device] = append(ids[device], id)
		if selected++; selected == limits.AlarmRetentionBound() {
			break
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	// Resume after the last examined claim, or start again once the old
	// claims are exhausted without filling the deletion bound.
	var nextAt *time.Time
	var nextID *uuid.UUID
	if selected == limits.AlarmRetentionBound() || examined == window {
		nextAt, nextID = &lastAt, &lastID
	}
	if _, err = advanceRetentionCursor(ctx, pool, cursorAt, cursorID, nextAt, nextID); err != nil {
		return 0, err
	}
	var deleted int64
	var failures error
	for _, device := range devices {
		n, err := pruneDeviceAlarms(ctx, pool, device, ids[device], limits)
		deleted += n
		failures = errors.Join(failures, err)
		if ctx.Err() != nil {
			break
		}
	}
	return deleted, failures
}

// advanceRetentionCursor moves the cursor from the position this pass read to
// next, only if no concurrent pass has moved it since: passes hold no
// maintenance lease, and a stale pass must not overwrite newer progress. A
// lost race leaves the newer cursor and reports false; the read before it has
// already proved the singleton row exists.
func advanceRetentionCursor(ctx context.Context, pool *pgxpool.Pool, fromAt *time.Time, fromID *uuid.UUID, nextAt *time.Time, nextID *uuid.UUID) (bool, error) {
	tag, err := pool.Exec(ctx, `UPDATE mdm_filevault_rotation_alarm_retention_cursor SET recorded_at=$1,alarm_id=$2
 WHERE singleton AND recorded_at IS NOT DISTINCT FROM $3::timestamptz AND alarm_id IS NOT DISTINCT FROM $4::uuid`, nextAt, nextID, fromAt, fromID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func pruneDeviceAlarms(ctx context.Context, pool *pgxpool.Pool, device string, ids []uuid.UUID, limits adminapi.FileVaultRotationLimits) (int64, error) {
	// A fresh READ COMMITTED statement after the lock observes any transition
	// committed while we waited. A repeatable-read snapshot would be unsafe.
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+device); err != nil {
		return 0, err
	}
	minimum, maximum := limits.IntervalMonthsBounds()
	tag, err := tx.Exec(ctx, `DELETE FROM mdm_filevault_rotation_alarms a WHERE `+obsoleteAlarm+` AND a.device_channel_id=$4 AND a.id=ANY($5::uuid[])`, limits.AlarmRetentionDays(), minimum, maximum, device, ids)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
