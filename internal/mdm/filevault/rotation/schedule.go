package rotation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Scheduled rotation (BMC-0385). An Owner sets a rotation interval in months
// on a FileVault document; when the device's current escrowed key is that
// many months old the server queues RotateFileVaultKey through the same
// custody path as the on-demand Owner request: the same locks and
// preconditions, the same sealed placeholder, and the same delivery-time
// materialiser. Nothing here generates, opens or handles key material. The
// server is the requester: the rotation row has no user and the source
// 'schedule', and the audit fact is mdm.filevault.rotation-scheduled with no
// user actor. Like the on-demand route it is behind the FileVault escrow
// switch.

// ErrNotDue refuses a scheduled request whose device is not (or no longer)
// due, or was asked too recently.
var ErrNotDue = errors.New("FileVault scheduled rotation is not due")

type scheduledRequester struct {
	retry time.Duration
}

// authorise has nothing to re-prove: the server acts on an Owner-set
// schedule, and admit checks that schedule with the device locked.
func (scheduledRequester) authorise(context.Context, pgx.Tx) error { return nil }

// admit requires the locked verdict to carry a schedule whose due instant
// has passed, and no rotation of the device, whatever its source, requested
// inside the retry spacing: a failed attempt is retried once a spacing, not
// once a maintenance tick.
func (r scheduledRequester) admit(ctx context.Context, tx pgx.Tx, verdict filevault.Verdict, device string, now time.Time) error {
	if verdict.RotationIntervalMonths == nil || verdict.NextRotationDueAt == nil || now.Before(*verdict.NextRotationDueAt) {
		return ErrNotDue
	}
	// Hold the schedule row the verdict read until commit, so an Owner
	// clearing or changing it waits for this request instead of racing it,
	// and re-check it is still the interval the verdict saw.
	var months int
	err := tx.QueryRow(ctx, `SELECT interval_months FROM mdm_filevault_rotation_schedules WHERE document_id=$1 FOR SHARE`, verdict.DocumentID).Scan(&months)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && months != *verdict.RotationIntervalMonths) {
		return ErrNotDue
	}
	if err != nil {
		return err
	}
	var recent bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_rotations WHERE device_channel_id=$1 AND requested_at>$2)`, device, now.Add(-r.retry)).Scan(&recent); err != nil {
		return err
	}
	if recent {
		return ErrNotDue
	}
	return nil
}

func (scheduledRequester) record(ctx context.Context, tx pgx.Tx, row rotationRow) error {
	if row.intervalMonths <= 0 {
		return ErrNotDue
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by,requested_source,requested_at) VALUES($1,$2,$3,$4,$5,$6,$7,'queued',NULL,'schedule',$8)`, row.id, row.device, row.enrolment, row.fromEscrow, row.fromGeneration, row.replyKey, row.command, row.now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-scheduled',$1,$2,$3::jsonb)`, filevault.AuditSubject(row.device), row.now, fmt.Sprintf(`{"schemaVersion":1,"rotationId":%q,"fromGeneration":%d,"intervalMonths":%d}`, row.id.String(), row.fromGeneration, row.intervalMonths))
	return err
}

// requestScheduled queues one scheduled rotation for a due device. It refuses
// with ErrDisabled while the escrow switch is off and ErrNotDue when the
// device is not due; every other refusal is the on-demand route's.
// It is unexported: only the maintenance sweep acts as the server requester.
func requestScheduled(ctx context.Context, pool *pgxpool.Pool, enabled bool, device string) (Receipt, error) {
	if !enabled {
		return Receipt{}, ErrDisabled
	}
	limits, err := scheduleLimits()
	if err != nil {
		return Receipt{}, err
	}
	return request(ctx, pool, device, scheduledRequester{retry: limits.Retry()})
}

// SweepResult counts one maintenance pass.
type SweepResult struct {
	Scheduled int
	Alarms    int
}

// scheduleCandidates is a cheap superset of the due devices: an active
// device-channel enrolment holding a FileVault document with a schedule,
// a current escrowed key at least the interval old, a persisted status a
// rotation may start from, no open or recent request, and not examined and
// refused inside the retry spacing.
// Each candidate is decided again, with the device locked, against its
// device-effective document.
const scheduleCandidates = `SELECT device_channel_id FROM (
 SELECT DISTINCT ON (e.device_channel_id) e.device_channel_id,(p.accepted_at AT TIME ZONE 'UTC' + make_interval(months => s.interval_months)) AT TIME ZONE 'UTC' AS due_at
 FROM mdm_enrolments e
 JOIN mdm_profile_documents d ON d.enrolment_id=e.id AND d.editor_kind='filevault'
 JOIN mdm_filevault_rotation_schedules s ON s.document_id=d.id
 JOIN mdm_filevault_prk_escrow p ON p.device_channel_id=e.device_channel_id AND p.state='current'
 JOIN mdm_filevault_status st ON st.device_channel_id=e.device_channel_id AND st.current_escrow_id=p.id AND NOT st.anomaly_open AND st.state IN ('escrowed_verified','stale')
 WHERE e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
  AND (p.accepted_at AT TIME ZONE 'UTC' + make_interval(months => s.interval_months)) AT TIME ZONE 'UTC'<=$1
  AND NOT EXISTS(SELECT 1 FROM mdm_filevault_rotations r WHERE r.device_channel_id=e.device_channel_id AND (r.requested_at>$2 OR r.state IN ('queued','in_flight','awaiting_confirmation','unknown_outcome')))
  AND NOT EXISTS(SELECT 1 FROM mdm_filevault_rotation_sweep_marks m WHERE m.device_channel_id=e.device_channel_id AND m.sweep='schedule' AND m.examined_at>$2)
 ORDER BY e.device_channel_id,due_at
) due ORDER BY due_at,device_channel_id LIMIT $3`

// alarmCandidates is a cheap superset of the devices that may owe an alarm:
// a scheduled key past its overdue grace (from the later of its due instant
// and the schedule's set instant, as the verdict computes it), or a scheduled attempt on the
// current key that failed or ended without a known outcome. Failure writers
// expire earlier nothing-owed marks in their own custody transaction. An
// unchanged failure under a withdrawn or unselected document must still yield
// its place in the bounded page after a later nothing-owed examination.
const alarmCandidates = `SELECT DISTINCT e.device_channel_id
 FROM mdm_enrolments e
 JOIN mdm_profile_documents d ON d.enrolment_id=e.id AND d.editor_kind='filevault'
 JOIN mdm_filevault_rotation_schedules s ON s.document_id=d.id
 JOIN mdm_filevault_prk_escrow p ON p.device_channel_id=e.device_channel_id AND p.state='current'
 WHERE e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
  AND NOT EXISTS(SELECT 1 FROM mdm_filevault_rotation_sweep_marks m WHERE m.device_channel_id=e.device_channel_id AND m.sweep='alarm' AND m.examined_at>$4)
  AND ((GREATEST((p.accepted_at AT TIME ZONE 'UTC' + make_interval(months => s.interval_months)) AT TIME ZONE 'UTC',s.set_at)+make_interval(days => $3)<=$1
    AND NOT EXISTS(SELECT 1 FROM mdm_filevault_rotation_alarms a WHERE a.device_channel_id=e.device_channel_id AND a.alarm_kind='missed' AND a.due_at=(p.accepted_at AT TIME ZONE 'UTC' + make_interval(months => s.interval_months)) AT TIME ZONE 'UTC'))
   OR EXISTS(SELECT 1 FROM mdm_filevault_rotations r WHERE r.device_channel_id=e.device_channel_id AND r.requested_source='schedule' AND r.from_escrow_id=p.id AND r.state IN ('failed','unknown_outcome')
    AND NOT EXISTS(SELECT 1 FROM mdm_filevault_rotation_alarms a WHERE a.device_channel_id=e.device_channel_id AND a.alarm_kind='failed' AND a.due_at=(p.accepted_at AT TIME ZONE 'UTC' + make_interval(months => s.interval_months)) AT TIME ZONE 'UTC')))
 ORDER BY e.device_channel_id LIMIT $2`

// SweepSchedule is one maintenance pass: it queues the due scheduled
// rotations, then raises the scheduled-rotation alarms. Both halves are
// bounded by the limits file and both are off while the escrow switch is
// off, exactly as the on-demand producer is. One device's failure does not
// strand the others; a cancelled context stops the pass.
func SweepSchedule(ctx context.Context, pool *pgxpool.Pool, enabled bool) (SweepResult, error) {
	var result SweepResult
	if !enabled {
		return result, nil
	}
	if pool == nil {
		return result, errors.New("FileVault rotation schedule dependencies are unavailable")
	}
	limits, err := scheduleLimits()
	if err != nil {
		return result, err
	}
	retry := limits.Retry()
	now, err := databaseNow(ctx, pool)
	if err != nil {
		return result, err
	}
	devices, err := candidates(ctx, pool, scheduleCandidates, now, now.Add(-retry), limits.SweepBound())
	if err != nil {
		return result, err
	}
	var failures error
	for _, device := range devices {
		_, err = request(ctx, pool, device, scheduledRequester{retry: retry})
		switch {
		case err == nil:
			result.Scheduled++
		case errors.Is(err, ErrNotDue), errors.Is(err, ErrConflict), errors.Is(err, ErrIneligible), errors.Is(err, ErrNotFound):
			// Not due under its effective document, or not rotatable now;
			// the verdict shows it and the alarm pass reports a miss. It is
			// not examined again inside the retry spacing.
			if err = mark(ctx, pool, device, "schedule"); err != nil {
				failures = errors.Join(failures, err)
			}
		default:
			// An unclassified per-device fault is still returned, but must
			// yield its place in the bounded page just like a refusal. The
			// failed request has rolled back; retry it after the same spacing.
			failures = errors.Join(failures, err)
			if ctx.Err() != nil {
				return result, failures
			}
			if markErr := mark(ctx, pool, device, "schedule"); markErr != nil {
				failures = errors.Join(failures, markErr)
			}
		}
	}
	alarmDevices, err := candidates(ctx, pool, alarmCandidates, now, limits.SweepBound(), limits.OverdueDaysValue(), now.Add(-retry))
	if err != nil {
		return result, errors.Join(failures, err)
	}
	for _, device := range alarmDevices {
		raised, err := raiseAlarms(ctx, pool, device)
		result.Alarms += raised
		if err != nil {
			failures = errors.Join(failures, err)
			if ctx.Err() != nil {
				return result, failures
			}
		}
	}
	// Retention runs after scheduling and alarms, so it cannot delay their
	// candidate selection or change their fairness marks.
	_, retentionErr := pruneAlarms(ctx, pool, limits)
	return result, errors.Join(failures, retentionErr)
}

// scheduleLimits reads the cadence and refuses a retry spacing shorter than
// the command lifetime, which would let a retry overlap the attempt before it.
func scheduleLimits() (adminapi.FileVaultRotationLimits, error) {
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		return limits, err
	}
	if limits.Retry() < CommandTTL {
		return limits, errors.New("FileVault rotation retry spacing is shorter than the command lifetime")
	}
	return limits, nil
}

const sweepMark = `INSERT INTO mdm_filevault_rotation_sweep_marks(device_channel_id,sweep,examined_at) VALUES($1,$2,clock_timestamp()) ON CONFLICT (device_channel_id,sweep) DO UPDATE SET examined_at=EXCLUDED.examined_at`

// mark records an examination to space refused or faulted schedule requests.
func mark(ctx context.Context, pool *pgxpool.Pool, device, sweep string) error {
	_, err := pool.Exec(ctx, sweepMark, device, sweep)
	return err
}

func databaseNow(ctx context.Context, pool *pgxpool.Pool) (time.Time, error) {
	var now time.Time
	err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC(), err
}

func candidates(ctx context.Context, pool *pgxpool.Pool, query string, args ...any) ([]string, error) {
	rows, err := pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var devices []string
	for rows.Next() {
		var device string
		if err = rows.Scan(&device); err != nil {
			return nil, err
		}
		devices = append(devices, device)
	}
	return devices, rows.Err()
}

// raiseAlarms decides one device's alarms against its device-effective
// document, with the device's FileVault custody lock held so a concurrent
// result cannot change the current key underneath. Each alarm is a durable
// claim on (device, due instant, kind) and its server audit fact, committed
// together; the fact reaches notification sinks through the existing
// audit-to-notification bridge. It carries the reason, the enrolment and the
// interval, never key material.
func raiseAlarms(ctx context.Context, pool *pgxpool.Pool, device string) (int, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var enrolment uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL AND enabled AND NOT checked_out ORDER BY updated_at DESC,id DESC LIMIT 1`, device).Scan(&enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	// Match the result path's target-before-custody lock order. Failure
	// writers invalidate marks under custody in the same transaction as the
	// transition; their application-clock ReceivedAt need not follow this
	// examination's database timestamp.
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		return 0, err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+device); err != nil {
		return 0, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return 0, err
	}
	finish := func(raised int) (int, error) {
		if raised == 0 {
			// Persist the no-op examination under the same locks as the
			// verdict. A new failure cannot slip between decision and mark.
			if _, err := tx.Exec(ctx, sweepMark, device, "alarm"); err != nil {
				return 0, err
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return 0, err
		}
		return raised, nil
	}
	verdict, err := filevault.ReadVerdict(ctx, tx, device, now)
	if err != nil {
		return 0, err
	}
	if verdict.RotationIntervalMonths == nil || verdict.NextRotationDueAt == nil {
		return finish(0)
	}
	due := *verdict.NextRotationDueAt
	var kinds []string
	if verdict.RotationOverdue {
		kinds = append(kinds, "missed")
	}
	var failed bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_rotations r JOIN mdm_filevault_prk_escrow p ON p.id=r.from_escrow_id AND p.state='current' WHERE r.device_channel_id=$1 AND r.requested_source='schedule' AND r.state IN ('failed','unknown_outcome'))`, device).Scan(&failed); err != nil {
		return 0, err
	}
	if failed {
		kinds = append(kinds, "failed")
	}
	raised := 0
	for _, kind := range kinds {
		tag, err := tx.Exec(ctx, `INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT (device_channel_id,due_at,alarm_kind) DO NOTHING`, uuid.New(), device, due, kind, now)
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		var audit uuid.UUID
		if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-alarm',$1,$2,$3::jsonb) RETURNING id`, filevault.AuditSubject(device), now, fmt.Sprintf(`{"schemaVersion":1,"reason":%q,"enrolmentId":%q,"intervalMonths":%d}`, kind, enrolment.String(), *verdict.RotationIntervalMonths)).Scan(&audit); err != nil {
			return 0, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO outbox_events(topic,payload,created_at,available_at) VALUES('audit.event-recorded',jsonb_build_object('auditEventId',$1::text),$2,$2)`, audit.String(), now); err != nil {
			return 0, err
		}
		raised++
	}
	return finish(raised)
}
