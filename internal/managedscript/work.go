package managedscript

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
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
}

// PendingWork locks the group, script and request heads that let this Mac run a
// library script, through delivery. Only the latest revision counts, and only
// with its own approval.
//
// A Run now was approved when it was queued, for the exact revision it names and
// so for the user it runs as. Archiving closes it, and so does ending the approval
// that an Operator's request relied on, each under the script lock and in the
// transaction that ends the approval. A newer revision leaves it behind here, and
// standingWork closes it when its requester could no longer ask for it.
// The move to script work closed every request from before it.
//
// The caller holds the Mac's row.
func PendingWork(ctx context.Context, tx pgx.Tx, device uuid.UUID) ([]Work, error) {
	assigned, err := scanWork(ctx, tx, `WITH eligible AS MATERIALIZED (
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
	if err != nil {
		return nil, err
	}
	var open []openRequest
	rows, err := tx.Query(ctx, `SELECT q.id,s.id,r.revision,q.origin,r.execution_context,r.interpreter,r.body,r.parameters,r.timeout_milliseconds,r.output_bytes_per_stream,NULL::integer,q.expires_at,
 q.requested_by_user_id, `+requestAgentUse+`,
 EXISTS (SELECT FROM managed_script_assignments a WHERE a.script_id=s.id AND a.removed_at IS NULL AND a.approved_revision=r.revision),
 q.requested_by_user_id IS NULL OR device_scope_admits_endpoint(q.requested_by_user_id,q.device_id)
 FROM managed_script_run_requests q
 JOIN managed_scripts s ON s.id=q.script_id AND s.archived_at IS NULL AND s.latest_revision=q.script_revision
 JOIN managed_script_revisions r ON r.script_id=q.script_id AND r.revision=q.script_revision
 WHERE q.device_id=$1 AND q.origin IN ('run-now','retry') AND q.completed_at IS NULL AND q.expires_at>clock_timestamp()
 AND r.execution_context IN ('root','signed-in-user')
 AND NOT EXISTS (SELECT FROM custom_attribute_scripts c WHERE c.script_id=s.id)
 AND (q.origin='run-now' OR EXISTS (SELECT FROM managed_script_assignments a
   JOIN device_groups g ON g.id=a.group_id
   JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$1
   WHERE a.script_id=s.id AND a.removed_at IS NULL AND a.approved_revision=r.revision AND a.retry_count>0))
 ORDER BY q.requested_at,q.id FOR SHARE OF s,q NOWAIT`, device)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var item openRequest
		if err := scanWorkRow(rows, &item.work, &item.requester, &item.agentUse, &item.approved, &item.inScope); err != nil {
			return nil, err
		}
		open = append(open, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	requested, err := standingWork(ctx, tx, device, open)
	if err != nil {
		return nil, err
	}
	return append(assigned, requested...), nil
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

func scanWork(ctx context.Context, tx pgx.Tx, query string, device uuid.UUID) ([]Work, error) {
	rows, err := tx.Query(ctx, query, device)
	if err != nil {
		return nil, ErrUnavailable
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
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return found, nil
}

// SettleWork follows a recorded library run: it closes the request that the run
// answered, with the rows of everyone else who asked for that run, and queues the retry that a failed scheduled run allows. The caller
// holds the device lock and has stored the run.
func SettleWork(ctx context.Context, tx pgx.Tx, device, entry, script uuid.UUID, revision int64, trigger string, failed bool, now time.Time) error {
	if err := lockScript(ctx, tx, script); err != nil {
		return err
	}
	if trigger != TriggerAssignment {
		// The Mac may have started before the last requester lost the run. With nobody left, the reported request itself counts as answered.
		if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests q SET completed_at=COALESCE(q.completed_at,$3),closed_reason='answered' FROM managed_script_run_requests a
			WHERE a.id=$1 AND a.device_id=$2 AND q.device_id=a.device_id AND q.script_id=a.script_id AND q.script_revision=a.script_revision
			AND q.origin=a.origin AND q.expires_at=a.expires_at AND (q.completed_at IS NULL OR q.id=a.id AND NOT EXISTS (SELECT FROM managed_script_run_requests o
				WHERE o.device_id=a.device_id AND o.script_id=a.script_id AND o.script_revision=a.script_revision
				AND o.origin=a.origin AND o.expires_at=a.expires_at AND o.completed_at IS NULL))`, entry, device, now); err != nil {
			return ErrUnavailable
		}
	}
	if !failed {
		return nil
	}
	return queueRetry(ctx, tx, device, script, revision, trigger, now)
}
