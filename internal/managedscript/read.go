package managedscript

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// libraryAttempts projects accepted administrator attempts into the run
// history columns. Each stored body already passed the strict result decoder.
const libraryAttempts = `SELECT a.run_id, a.device_id, p.source_id, a.script_revision, p.trigger_kind, a.started_at,
	(j.body->>'durationMilliseconds')::integer, j.body->'outcome'->>'kind',
	(j.body->'outcome'->>'exitCode')::smallint, (j.body->'outcome'->>'signal')::smallint, j.body->'outcome'->>'reason',
	(j.body->'outcome'->>'kind')<>'exited' OR (j.body->'outcome'->>'exitCode')::integer<>0,
	j.body->'stdout'->>'maskedText', (j.body->'stdout'->>'truncated')::boolean,
	j.body->'stderr'->>'maskedText', (j.body->'stderr'->>'truncated')::boolean, a.received_at, NULL::text, false
	FROM managed_script_attempts a
	JOIN managed_script_permits p USING (device_id, effective_revision, script_id)
	CROSS JOIN LATERAL (SELECT convert_from(a.result_body, 'UTF8')::jsonb AS body) j
	WHERE a.purpose='library'`

// workRuns projects the library and package runs reported against a signed script
// work document. A run whose output has expired is no longer history. A run that
// never started has no times of its own, so it takes the time it was reported. For
// the signed-in user that is most often a Mac with nobody signed in, which is not a
// failure.
const workRuns = `SELECT w.run_id, w.device_id, w.script_id, w.script_revision, w.trigger_kind, COALESCE(w.started_at, w.received_at),
	LEAST(COALESCE(extract(epoch FROM w.finished_at-w.started_at)*1000, 0), 2147483647)::integer, w.outcome,
	w.exit_code, w.signal, NULL::text,
	CASE WHEN w.outcome='not-started' THEN w.run_as<>'signed-in-user' ELSE w.outcome<>'exited' OR w.exit_code<>0 END,
	w.stdout_text, w.stdout_truncated, w.stderr_text, w.stderr_truncated, w.received_at, w.run_as, w.may_still_be_running
	FROM script_work_runs w WHERE w.purpose IN ('library','package') AND w.expired_at IS NULL`

// runHistory is every recorded run of a library script, for itself or for a
// package: results matched to legacy issuances, attempts reported against a signed
// administrator permit, and runs reported against a signed script work document.
const runHistory = `SELECT run_id, device_id, script_id, script_revision, trigger, started_at, duration_milliseconds, outcome,
	exit_code, signal, refusal_reason, failed, stdout_text, stdout_truncated, stderr_text, stderr_truncated, received_at,
	NULL::text AS run_as, false AS may_still_be_running
	FROM managed_script_runs UNION ALL ` + libraryAttempts + ` UNION ALL ` + workRuns

const summarySelect = `SELECT s.id, s.name, s.description, s.latest_revision, r.interpreter, r.execution_context, s.created_at, s.archived_at,
	(SELECT count(*) FROM managed_script_assignments a WHERE a.script_id=s.id AND a.removed_at IS NULL) AS assignments,
	(SELECT count(*) FROM (` + runHistory + `) x WHERE x.script_id=s.id) AS runs,
	(SELECT count(*) FROM (` + runHistory + `) x WHERE x.script_id=s.id AND x.failed) AS failed_runs,
	EXISTS(SELECT 1 FROM managed_script_assignments a WHERE a.script_id=s.id AND a.removed_at IS NULL AND a.approved_revision=s.latest_revision) AS latest_revision_approved
	FROM managed_scripts s JOIN managed_script_revisions r ON r.script_id=s.id AND r.revision=s.latest_revision`

func scanSummary(row pgx.Row, extra ...any) (Summary, error) {
	var summary Summary
	var id uuid.UUID
	fields := []any{&id, &summary.Name, &summary.Description, &summary.LatestRevision, &summary.Interpreter, &summary.ExecutionContext,
		&summary.CreatedAt, &summary.ArchivedAt, &summary.Assignments, &summary.Runs, &summary.FailedRuns, &summary.LatestRevisionApproved}
	if err := row.Scan(append(fields, extra...)...); err != nil {
		return Summary{}, err
	}
	summary.ID = id.String()
	summary.CreatedAt = summary.CreatedAt.UTC()
	return summary, nil
}

// List returns the live scripts, newest first.
func (s *Service) List(ctx context.Context, session auth.Session) ([]Summary, error) {
	if !s.ready(ctx) {
		return nil, ErrInvalid
	}
	items := []Summary{}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := authorize(ctx, tx, session, now, authz.ScriptsRun); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, summarySelect+` WHERE s.archived_at IS NULL ORDER BY s.created_at DESC, s.id`)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			summary, err := scanSummary(rows)
			if err != nil {
				return ErrUnavailable
			}
			items = append(items, summary)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

// Get returns one script with every revision, its live assignments and any
// most recent publish-ended assignments.
func (s *Service) Get(ctx context.Context, session auth.Session, scriptID string) (Script, error) {
	return s.get(ctx, session, scriptID, authz.ScriptsRun)
}

const assignmentProjection = `json_build_object(
	'id', a.id, 'groupId', a.group_id, 'groupName', g.name, 'frequency', a.frequency,
	'intervalSeconds', a.interval_seconds, 'retryCount', a.retry_count, 'assignedAt', a.assigned_at,
	'skippedTargets', (SELECT json_agg(json_build_object('endpointId', e.id, 'reason', $2::text) ORDER BY e.id)
		FROM device_group_memberships m JOIN managed_endpoints e ON e.id=m.endpoint_id AND e.platform='linux'
		WHERE m.group_id=g.id AND m.revision=g.current_revision)
)`

// get reads under the caller's own capability: an agent use is admitted for
// one capability, so a write reads its result back under scripts.manage.
func (s *Service) get(ctx context.Context, session auth.Session, scriptID string, capability authz.Capability) (Script, error) {
	id, err := canonicalid.Read(scriptID)
	if !s.ready(ctx) || err != nil {
		return Script{}, ErrNotFound
	}
	var script Script
	// Authority needs fresh reads as it locks the session and checks lifetimes.
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := authorize(ctx, tx, session, now, capability); err != nil {
			return err
		}
		// One statement gives all detail the same snapshot. Stream history and
		// attach the ordered groups just once, not once per revision.
		revisions, err := tx.Query(ctx, `WITH summary AS MATERIALIZED (`+summarySelect+` WHERE s.id=$1)
			SELECT summary.*, h.revision, h.created_at, h.interpreter, h.execution_context, h.body, h.parameters,
				h.timeout_milliseconds, h.output_bytes_per_stream,
				CASE WHEN h.revision=summary.latest_revision THEN (
					SELECT coalesce(json_agg(`+assignmentProjection+` ORDER BY g.name, a.group_id), '[]'::json)
					FROM managed_script_assignments a JOIN device_groups g ON g.id=a.group_id
					WHERE a.script_id=$1 AND a.removed_at IS NULL
				) END,
				CASE WHEN h.revision=summary.latest_revision THEN (
					SELECT coalesce(json_agg(`+assignmentProjection+` ORDER BY g.name, a.group_id), '[]'::json)
					FROM managed_script_assignments a JOIN device_groups g ON g.id=a.group_id
					WHERE summary.archived_at IS NULL
					  AND summary.assignments = 0
					  AND a.script_id=$1
					  AND a.removed_at = (
						SELECT max(x.removed_at)
						FROM managed_script_assignments x
						WHERE x.script_id=$1 AND x.removed_at IS NOT NULL
					  )
					  AND EXISTS (
						SELECT 1
						FROM managed_script_revisions r
						WHERE r.script_id=$1 AND r.created_at = a.removed_at
					  )
					  AND NOT EXISTS (
						SELECT 1
						FROM audit_events e
						WHERE e.subject_id=$1
						  AND e.event_type='managed-script.assignment-changed'
						  AND e.occurred_at > a.removed_at
					  )
				) END
			FROM summary JOIN managed_script_revisions h ON h.script_id=summary.id
			ORDER BY h.revision DESC`, id, targetplatform.SkipReasonPlatform)
		if err != nil {
			return ErrUnavailable
		}
		defer revisions.Close()
		for revisions.Next() {
			var revision Revision
			var parameters, assignments, previousAssignments []byte
			script.Summary, err = scanSummary(revisions, &revision.Revision, &revision.CreatedAt, &revision.Interpreter, &revision.ExecutionContext,
				&revision.Body, &parameters, &revision.TimeoutMilliseconds, &revision.OutputBytesPerStream, &assignments, &previousAssignments)
			if err != nil || json.Unmarshal(parameters, &revision.Parameters) != nil {
				return ErrUnavailable
			}
			if revision.Revision == script.LatestRevision {
				if json.Unmarshal(assignments, &script.AssignmentList) != nil ||
					json.Unmarshal(previousAssignments, &script.PreviousAssignments) != nil {
					return ErrUnavailable
				}
			}
			revision.CreatedAt = revision.CreatedAt.UTC()
			script.Revisions = append(script.Revisions, revision)
		}
		if revisions.Err() != nil {
			return ErrUnavailable
		}
		if len(script.Revisions) == 0 {
			return ErrNotFound
		}
		for i := range script.AssignmentList {
			script.AssignmentList[i].AssignedAt = script.AssignmentList[i].AssignedAt.UTC()
		}
		for i := range script.PreviousAssignments {
			script.PreviousAssignments[i].AssignedAt = script.PreviousAssignments[i].AssignedAt.UTC()
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE d.status IS NULL), count(*) FILTER (WHERE $1::uuid=ANY(w.left_out))
			FROM (SELECT DISTINCT m.endpoint_id AS id FROM managed_script_assignments a
				JOIN device_groups g ON g.id=a.group_id
				JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
				JOIN managed_endpoints e ON e.id=m.endpoint_id AND e.status='active' AND e.platform='macos'
				WHERE a.script_id=$1 AND a.removed_at IS NULL AND a.frequency IN ('once', 'recurring')) mac
			LEFT JOIN script_work_devices d ON d.device_id=mac.id
			LEFT JOIN script_work_documents w ON w.device_id=mac.id AND w.superseded_at IS NULL`, id).Scan(&script.AgentUpdateNeeded, &script.WaitingForRoom); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Script{}, err
	}
	return script, nil
}

// scope reads the script and device that a filter names, or nil for any.
func (filter RunFilter) scope() (script, device any, err error) {
	for _, field := range []struct {
		value string
		out   *any
	}{{filter.ScriptID, &script}, {filter.DeviceID, &device}} {
		if field.value == "" {
			continue
		}
		parsed, err := canonicalid.Read(field.value)
		if err != nil {
			return nil, nil, ErrInvalid
		}
		*field.out = parsed
	}
	return script, device, nil
}

// WaitingForUser returns the scripts that Macs hold until someone signs in, for a
// script, a device or both, up to one page. Each comes from the Mac's last status.
// It stays listed only while the Mac's current signed work still offers that script
// to the signed-in user and no later run has answered it.
func (s *Service) WaitingForUser(ctx context.Context, session auth.Session, filter RunFilter) ([]WaitingRun, error) {
	if !s.ready(ctx) {
		return nil, ErrInvalid
	}
	script, device, err := filter.scope()
	if err != nil {
		return nil, err
	}
	waiting := []WaitingRun{}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := authorize(ctx, tx, session, now, authz.ScriptsRun); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT m.id, m.name, s.id, s.name, e.script_revision, e.trigger_kind, d.status_at
			FROM script_work_devices d
			JOIN managed_endpoints m ON m.id=d.device_id AND m.status='active'
			CROSS JOIN LATERAL jsonb_array_elements(d.status->'waiting') w
			JOIN script_work_documents x ON x.device_id=d.device_id AND x.superseded_at IS NULL
			JOIN script_work_entries e ON e.document_id=x.id AND e.entry_id::text=w->>'entryId'
			JOIN managed_scripts s ON s.id=e.script_id AND s.archived_at IS NULL
			WHERE w->>'reason'='no-signed-in-user' AND e.purpose='library' AND e.run_as='signed-in-user' AND e.not_after > $3
			  AND ($1::uuid IS NULL OR s.id=$1) AND ($2::uuid IS NULL OR m.id=$2)
			  AND NOT EXISTS (SELECT FROM script_work_runs r WHERE r.device_id=d.device_id AND r.entry_id=e.entry_id
				AND r.script_revision=e.script_revision AND r.received_at >= d.status_at)
			ORDER BY m.name, m.id, s.name, e.entry_id LIMIT $4`, script, device, now, limits.PageSize)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item WaitingRun
			var deviceID, scriptID uuid.UUID
			if err := rows.Scan(&deviceID, &item.DeviceName, &scriptID, &item.ScriptName, &item.ScriptRevision, &item.Trigger, &item.ReportedAt); err != nil {
				return ErrUnavailable
			}
			item.DeviceID, item.ScriptID, item.ReportedAt = deviceID.String(), scriptID.String(), item.ReportedAt.UTC()
			waiting = append(waiting, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return waiting, nil
}

// Runs returns recorded runs, newest first, for a script, a device or both,
// optionally only the failures.
func (s *Service) Runs(ctx context.Context, session auth.Session, filter RunFilter) ([]RunView, error) {
	if !s.ready(ctx) {
		return nil, ErrInvalid
	}
	script, device, err := filter.scope()
	if err != nil {
		return nil, err
	}
	limit := filter.Limit
	if limit == 0 {
		limit = limits.PageSize
	}
	if limit < 0 || limit > limits.PageSize {
		return nil, ErrInvalid
	}
	var before, beforeRun, beforeDevice any
	if filter.Before != nil {
		before = filter.Before.UTC()
	}
	if filter.BeforeRunID != "" || filter.BeforeDeviceID != "" {
		runID, runOK := canonicalID(filter.BeforeRunID)
		deviceID, deviceOK := canonicalID(filter.BeforeDeviceID)
		if before == nil || !runOK || !deviceOK || (filter.DeviceID != "" && filter.BeforeDeviceID != filter.DeviceID) {
			return nil, ErrInvalid
		}
		beforeRun, beforeDevice = runID, deviceID
	}
	runs := []RunView{}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := authorize(ctx, tx, session, now, authz.ScriptsRun); err != nil {
			return err
		}
		if script != nil {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_scripts WHERE id=$1)`, script).Scan(&exists); err != nil {
				return ErrUnavailable
			}
			if !exists {
				return ErrNotFound
			}
		}
		rows, err := tx.Query(ctx, `SELECT x.run_id, x.device_id, e.name, x.script_id, s.name, x.script_revision, x.trigger, x.started_at, x.duration_milliseconds, x.outcome,
			x.exit_code, x.signal, x.refusal_reason, x.failed, x.stdout_text, x.stdout_truncated, x.stderr_text, x.stderr_truncated, x.received_at, x.run_as, x.may_still_be_running
			FROM (`+runHistory+`) x
			JOIN managed_scripts s ON s.id=x.script_id
			JOIN managed_endpoints e ON e.id=x.device_id
			WHERE ($1::uuid IS NULL OR x.script_id=$1) AND ($2::uuid IS NULL OR x.device_id=$2) AND (NOT $3 OR x.failed)
			  AND ($4::timestamptz IS NULL OR x.received_at < $4
			       OR (x.received_at = $4 AND (x.run_id, x.device_id) > ($5::uuid, $6::uuid)))
			ORDER BY x.received_at DESC, x.run_id, x.device_id LIMIT $7`, script, device, filter.FailedOnly, before, beforeRun, beforeDevice, limit)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var run RunView
			var runID, deviceID, scriptID uuid.UUID
			var exit, signal *int16
			var stdout, stderr *string
			var stdoutTruncated, stderrTruncated *bool
			if err := rows.Scan(&runID, &deviceID, &run.DeviceName, &scriptID, &run.ScriptName, &run.ScriptRevision, &run.Trigger, &run.StartedAt, &run.DurationMilliseconds, &run.Outcome,
				&exit, &signal, &run.RefusalReason, &run.Failed, &stdout, &stdoutTruncated, &stderr, &stderrTruncated, &run.ReceivedAt, &run.RunAs, &run.MayStillBeRunning); err != nil {
				return ErrUnavailable
			}
			run.RunID, run.DeviceID, run.ScriptID = runID.String(), deviceID.String(), scriptID.String()
			run.StartedAt = run.StartedAt.UTC()
			run.EndedAt = run.StartedAt.Add(time.Duration(run.DurationMilliseconds) * time.Millisecond).UTC()
			run.ReceivedAt = run.ReceivedAt.UTC()
			if exit != nil {
				value := int(*exit)
				run.ExitCode = &value
			}
			if signal != nil {
				value := int(*signal)
				run.Signal = &value
			}
			if stdout != nil && stdoutTruncated != nil {
				run.Stdout = &Stream{Text: *stdout, Truncated: *stdoutTruncated}
			}
			if stderr != nil && stderrTruncated != nil {
				run.Stderr = &Stream{Text: *stderr, Truncated: *stderrTruncated}
			}
			runs = append(runs, run)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return runs, nil
}
