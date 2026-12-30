package managedscript

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

const (
	standingWorkEntryCap  = 100 * time.Millisecond
	standingRetryMinPause = 10 * time.Millisecond
	standingRetryMaxPause = 50 * time.Millisecond
)

// Work is one library script that a Mac may run now. EntryID is the script for
// an assignment and the request otherwise. Expires is set for a request.
type Work struct {
	EntryID, ScriptID    uuid.UUID
	Revision             uint64
	Trigger              string
	RunAs                string
	Interpreter          string
	Body                 string
	Parameters           []Parameter
	TimeoutMilliseconds  uint64
	OutputBytesPerStream uint64
	IntervalSeconds      *uint64
	Expires              *time.Time
	// Handoff travels with the candidate, never in the signed payload.
	Handoff Handoff `json:"-"`
}

// PendingWork locks the group, script and request heads that let this Mac run a
// library script, through delivery. Only the latest revision counts, and only
// with its own approval.
//
// Standing assignments acquire the shared group delivery lease non-blocking
// before reading published membership so membership stays stable through
// commit. Contended standing assignments or personal requests defer with at
// most one bounded jittered retry rather than releasing unchecked work or
// aborting unrelated entries.
//
// The caller holds the Mac's row.
func PendingWork(ctx context.Context, tx pgx.Tx, device uuid.UUID) ([]Work, error) {
	assigned, err := pendingAssignedWork(ctx, tx, device)
	if err != nil {
		return nil, err
	}
	open, err := pendingOpenRequests(ctx, tx, device)
	if err != nil {
		return nil, err
	}
	requested, err := standingWork(ctx, tx, device, open)
	if err != nil {
		return nil, err
	}
	return append(assigned, requested...), nil
}

// pendingAssignedWork loads standing script assignments for device under a
// non-blocking group delivery lease and share locks on script, assignment and
// group rows. On lock contention (55P03) it rolls back its savepoint and
// retries at most once with 10 to 50 ms jitter within the remaining deadline.
// When no standing assignment currently matches device, it returns without
// taking the delivery lease or recording a deferral.
func pendingAssignedWork(ctx context.Context, tx pgx.Tx, device uuid.UUID) ([]Work, error) {
	var hasCandidates bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM managed_script_assignments a
		JOIN managed_scripts s ON s.id=a.script_id AND s.archived_at IS NULL
		JOIN device_groups g ON g.id=a.group_id
		JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$1
		WHERE a.removed_at IS NULL AND a.approved_revision=s.latest_revision
		  AND a.frequency IN ('once','recurring')
		  AND NOT EXISTS (SELECT FROM custom_attribute_scripts c WHERE c.script_id=s.id)
	)`, device).Scan(&hasCandidates); err != nil {
		return nil, ErrUnavailable
	}
	if !hasCandidates {
		return nil, nil
	}
	entryCap := standingWorkEntryCap
	var timedOut bool
	if fixtureCap, record := auth.DeliveryFixtureCap(ctx); record != nil {
		entryCap = fixtureCap
		defer func() { record(timedOut) }()
	}
	entryDeadline := time.Now().Add(entryCap)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(entryDeadline) {
		entryDeadline = ctxDeadline
	}
	for attempt := range 2 {
		if ctx.Err() != nil || time.Until(entryDeadline) <= 0 {
			timedOut = true
			obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredTimeout)
			return nil, nil
		}
		sp, err := tx.Begin(ctx)
		if err != nil {
			return nil, ErrUnavailable
		}
		held, leaseErr := secrettarget.TryLockGroupDelivery(ctx, sp)
		if leaseErr != nil {
			if sp.Rollback(ctx) != nil {
				return nil, ErrUnavailable
			}
			obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredUnavailable)
			return nil, nil
		}
		if !held {
			if sp.Rollback(ctx) != nil {
				return nil, ErrUnavailable
			}
			if attempt == 0 && waitStandingRetry(ctx, entryDeadline) {
				continue
			}
			obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredBusy)
			return nil, nil
		}
		assigned, scanErr := scanWorkRaw(ctx, sp, `WITH eligible AS MATERIALIZED (
 SELECT s.id,r.revision,r.execution_context,r.interpreter,r.body,r.parameters,r.timeout_milliseconds,r.output_bytes_per_stream,a.interval_seconds
 FROM managed_script_assignments a
 JOIN managed_scripts s ON s.id=a.script_id AND s.archived_at IS NULL
 JOIN managed_script_revisions r ON r.script_id=s.id AND r.revision=s.latest_revision
 JOIN device_groups g ON g.id=a.group_id
 JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$1
 WHERE a.removed_at IS NULL AND a.approved_revision=r.revision
 AND a.frequency IN ('once','recurring')
 AND r.execution_context IN ('root','signed-in-user')
 AND NOT EXISTS (SELECT FROM custom_attribute_scripts c WHERE c.script_id=s.id)
 AND (a.interval_seconds IS NOT NULL OR NOT EXISTS (SELECT FROM script_work_runs x WHERE x.device_id=$1
   AND x.entry_id=s.id AND x.script_revision=r.revision AND x.spent))
 FOR SHARE OF s,a,g NOWAIT
 ) SELECT DISTINCT ON (id) id,id,revision,'assignment',execution_context,interpreter,body,parameters,timeout_milliseconds,output_bytes_per_stream,interval_seconds,NULL::timestamptz
 FROM eligible ORDER BY id,interval_seconds NULLS LAST`, device)
		if scanErr != nil {
			if sp.Rollback(ctx) != nil {
				return nil, ErrUnavailable
			}
			var pgErr *pgconn.PgError
			if errors.As(scanErr, &pgErr) && pgErr.Code == "55P03" {
				if attempt == 0 && waitStandingRetry(ctx, entryDeadline) {
					continue
				}
				obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredBusy)
				return nil, nil
			}
			obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredUnavailable)
			return nil, nil
		}
		if sp.Commit(ctx) != nil {
			return nil, ErrUnavailable
		}
		return assigned, nil
	}
	obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredBusy)
	return nil, nil
}

// pendingOpenRequests reads open run-now and retry candidate entries for device
// without acquiring locks, excluding scheduled runs whose starts_at is still in
// the future on the database clock. Each entry is then locked and rechecked
// individually inside auth.CheckDeliveryWith so contention on one entry defers
// only that entry (with step 06's single retry and deferral counter) and lets
// the next entry proceed.
func pendingOpenRequests(ctx context.Context, tx pgx.Tx, device uuid.UUID) ([]openRequest, error) {
	rows, err := tx.Query(ctx, `SELECT q.id,s.id,r.revision,q.origin,r.execution_context,r.interpreter,r.body,r.parameters,r.timeout_milliseconds,r.output_bytes_per_stream,NULL::integer,q.expires_at,
 q.requested_by_user_id, `+requestAgentUse+`, q.requested_at, q.starts_at, q.episode_id, q.remediation_policy_id, q.remediation_revision, q.attempt
 FROM managed_script_run_requests q
 JOIN managed_scripts s ON s.id=q.script_id
 JOIN managed_script_revisions r ON r.script_id=q.script_id AND r.revision=q.script_revision
 WHERE q.device_id=$1 AND q.origin IN ('run-now','retry') AND q.completed_at IS NULL
 AND (q.starts_at IS NULL OR q.starts_at <= clock_timestamp())
 AND r.execution_context IN ('root','signed-in-user')
 AND NOT EXISTS (SELECT FROM custom_attribute_scripts c WHERE c.script_id=s.id)
 ORDER BY q.requested_at,q.id`, device)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var open []openRequest
	for rows.Next() {
		var item openRequest
		if err := scanWorkRow(rows, &item.work, &item.requester, &item.agentUse, &item.requestedAt,
			&item.startsAt, &item.episodeID, &item.remediationPolicy, &item.remediationRevision, &item.attempt); err != nil {
			return nil, ErrUnavailable
		}
		open = append(open, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return open, nil
}

func waitStandingRetry(ctx context.Context, deadline time.Time) bool {
	// #nosec G404 -- retry jitter, not a security value.
	pause := standingRetryMinPause + rand.N(standingRetryMaxPause-standingRetryMinPause+1)
	if time.Until(deadline) <= pause {
		return false
	}
	timer := time.NewTimer(pause)
	select {
	case <-ctx.Done():
		timer.Stop()
		return false
	case <-timer.C:
		return true
	}
}

// scanWorkRow reads the columns of one Work, then any extra ones.
func scanWorkRow(rows pgx.Rows, item *Work, extra ...any) error {
	var parameters []byte
	if err := rows.Scan(append([]any{&item.EntryID, &item.ScriptID, &item.Revision, &item.Trigger, &item.RunAs, &item.Interpreter, &item.Body, &parameters,
		&item.TimeoutMilliseconds, &item.OutputBytesPerStream, &item.IntervalSeconds, &item.Expires}, extra...)...); err != nil {
		return ErrUnavailable
	}
	if json.Unmarshal(parameters, &item.Parameters) != nil {
		return ErrUnavailable
	}
	return nil
}

func scanWorkRaw(ctx context.Context, tx pgx.Tx, query string, device uuid.UUID) ([]Work, error) {
	rows, err := tx.Query(ctx, query, device)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []Work
	for rows.Next() {
		var item Work
		if err := scanWorkRow(rows, &item); err != nil {
			return nil, err
		}
		found = append(found, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return found, nil
}

// SettleWork follows a recorded library run: it closes the request that the run
// answered, with the rows of everyone else who asked for that immediate run,
// and queues the retry that a failed scheduled assignment allows. Scheduled
// one-off and remediation requests settle strictly by their own request ID.
// An unsettled report (not-started) can only expire an open request, never
// answer it or change an earlier closure. The caller holds the device lock
// and has stored the run.
func SettleWork(ctx context.Context, tx pgx.Tx, device, entry, script uuid.UUID, revision int64, trigger string, settled, failed bool, now time.Time) error {
	if err := lockScript(ctx, tx, script); err != nil {
		return err
	}
	if trigger != TriggerAssignment {
		// The Mac may have started before the last requester lost the run. With nobody left in that cohort, the reported request itself counts as answered.
		if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests q
			SET completed_at=COALESCE(q.completed_at,$3), closed_reason=CASE WHEN $4 THEN 'answered' ELSE 'expired' END
			FROM managed_script_run_requests a
			WHERE a.id=$1 AND a.device_id=$2
			  AND ($4 OR (q.completed_at IS NULL AND q.expires_at <= $3))
			  AND (q.id=a.id OR (a.starts_at IS NULL AND a.episode_id IS NULL
				AND q.starts_at IS NULL AND q.episode_id IS NULL
				AND q.device_id=a.device_id AND q.script_id=a.script_id AND q.script_revision=a.script_revision
				AND q.origin=a.origin AND q.expires_at=a.expires_at))
			  AND (q.completed_at IS NULL OR (q.id=a.id AND NOT EXISTS (SELECT FROM managed_script_run_requests o
				WHERE o.completed_at IS NULL
				  AND a.starts_at IS NULL AND a.episode_id IS NULL
				  AND o.starts_at IS NULL AND o.episode_id IS NULL
				  AND o.device_id=a.device_id AND o.script_id=a.script_id AND o.script_revision=a.script_revision
				  AND o.origin=a.origin AND o.expires_at=a.expires_at)))`, entry, device, now, settled); err != nil {
			return ErrUnavailable
		}
	}
	if !settled || !failed {
		return nil
	}
	return queueRetry(ctx, tx, device, script, revision, trigger, now)
}
