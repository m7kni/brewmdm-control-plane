package managedscript

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

type readScope struct {
	actor      auth.Actor
	op         auth.Operation
	qualified  []uuid.UUID
	restricted bool
	selected   uuid.NullUUID
}

// authorizeRead resolves the active actor and qualifying role assignments for a
// script read inside tx. scripts.manage reads remain fleet-wide; scripts.run
// reads admit group-limited runners whose queries filter through access_rows.
func authorizeRead(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, capability authz.Capability, opKey string) (readScope, error) {
	if session.AgentGrant != nil && session.ID != "" {
		return readScope{}, ErrForbidden
	}
	resolved, err := resolveScriptActor(ctx, tx, session, now, capability, "scripts:read")
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return readScope{}, ErrForbidden
	}
	if err != nil {
		return readScope{}, ErrUnavailable
	}
	op := auth.OperationFor(opKey, authz.FleetRead, authz.ScriptsRun)
	if capability == authz.ScriptsManage {
		op = auth.OperationFor(opKey, authz.FleetRead, authz.ScriptsRun, authz.ScriptsManage)
	}
	qualified, err := auth.QualifyForList(ctx, tx, resolved, op)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return readScope{}, ErrForbidden
	}
	if err != nil {
		return readScope{}, ErrUnavailable
	}
	restricted, err := auth.AccessRestricted(ctx, tx, resolved, qualified)
	if err != nil {
		return readScope{}, ErrUnavailable
	}
	if capability == authz.ScriptsManage && restricted {
		return readScope{}, ErrForbidden
	}
	scope := readScope{actor: resolved, op: op, qualified: qualified, restricted: restricted}
	if session.SelectedGrant != nil {
		// Fleet-wide device access never confers script management or draft access.
		scope.restricted = true
		scope.selected = uuid.NullUUID{UUID: session.SelectedGrant.TokenID, Valid: true}
	}
	return scope, nil
}

// visibleHistoryScript also applies to device history, where there is no
// script filter to check before reading waiting, completed or withdrawn work.
const visibleHistoryScript = `(EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR
	(s.archived_at IS NULL AND EXISTS (SELECT 1 FROM managed_script_assignments a
	 WHERE a.script_id=s.id AND a.removed_at IS NULL AND a.approved_revision=s.latest_revision)))`

// checkReadFilters enforces per-device reach and live-approved script
// visibility for filtered history reads so hidden drafts and out-of-scope
// devices answer identically to missing ones (404).
func checkReadFilters(ctx context.Context, tx pgx.Tx, scope readScope, script, device any, requireScriptExists bool) error {
	if device != nil {
		deviceID, ok := device.(uuid.UUID)
		if !ok {
			return ErrInvalid
		}
		decision, err := auth.Decide(ctx, tx, scope.actor, scope.op, devicescope.Target{Kind: devicescope.TargetEndpoint, ID: deviceID})
		if err != nil {
			return ErrUnavailable
		}
		switch decision.Result {
		case auth.Permit:
		case auth.Invisible:
			return ErrNotFound
		default:
			return ErrForbidden
		}
	}
	if script != nil {
		if scope.restricted {
			var visible bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(
				SELECT 1 FROM managed_scripts s
				WHERE s.id=$1 AND s.archived_at IS NULL
				  AND EXISTS(SELECT 1 FROM managed_script_assignments a
					WHERE a.script_id=s.id AND a.removed_at IS NULL AND a.approved_revision=s.latest_revision)
			)`, script).Scan(&visible); err != nil {
				return ErrUnavailable
			}
			if !visible {
				return ErrNotFound
			}
		} else if requireScriptExists {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_scripts WHERE id=$1)`, script).Scan(&exists); err != nil {
				return ErrUnavailable
			}
			if !exists {
				return ErrNotFound
			}
		}
	}
	return nil
}

// libraryAttempts projects accepted administrator attempts into the run
// history columns. Each stored body already passed the strict result decoder.
const libraryAttempts = `SELECT a.run_id, a.device_id, p.source_id, a.script_revision, p.trigger_kind, a.started_at,
	(j.body->>'durationMilliseconds')::integer, j.body->'outcome'->>'kind',
	(j.body->'outcome'->>'exitCode')::smallint, (j.body->'outcome'->>'signal')::smallint, j.body->'outcome'->>'reason',
	(j.body->'outcome'->>'kind')<>'exited' OR (j.body->'outcome'->>'exitCode')::integer<>0,
	j.body->'stdout'->>'maskedText', (j.body->'stdout'->>'truncated')::boolean,
	j.body->'stderr'->>'maskedText', (j.body->'stderr'->>'truncated')::boolean, a.received_at, NULL::text, false, NULL::uuid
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
	w.stdout_text, w.stdout_truncated, w.stderr_text, w.stderr_truncated, w.received_at, w.run_as, w.may_still_be_running, CASE WHEN w.purpose='library' THEN w.entry_id END
	FROM script_work_runs w WHERE w.purpose IN ('library','package') AND w.expired_at IS NULL`

// runHistory is every recorded run of a library script, for itself or for a
// package: results matched to legacy issuances, attempts reported against a signed
// administrator permit, and runs reported against a signed script work document.
const runHistory = `SELECT run_id, device_id, script_id, script_revision, trigger, started_at, duration_milliseconds, outcome,
	exit_code, signal, refusal_reason, failed, stdout_text, stdout_truncated, stderr_text, stderr_truncated, received_at,
	NULL::text AS run_as, false AS may_still_be_running, NULL::uuid AS entry_id
	FROM managed_script_runs UNION ALL ` + libraryAttempts + ` UNION ALL ` + workRuns

// A shared immediate run's entry ID names one requester, not necessarily the
// one reading it. Match the same cohort as SettleWork and the exact token, not
// merely its issuer. Scheduled and remediation entries match strictly by own.id=entry.id.
// Legacy attempts and package steps have no library entry.
const permittedResult = `((SELECT token_id FROM reader) IS NULL OR (
	s.archived_at IS NULL AND x.script_revision=s.latest_revision AND EXISTS (
		SELECT FROM managed_script_assignments a WHERE a.script_id=s.id AND a.removed_at IS NULL AND a.approved_revision=x.script_revision
	) AND EXISTS (
		SELECT FROM managed_script_run_requests entry
		JOIN managed_script_run_requests own ON (
			own.id=entry.id
			OR (entry.starts_at IS NULL AND entry.episode_id IS NULL
				AND own.starts_at IS NULL AND own.episode_id IS NULL
				AND own.device_id=entry.device_id AND own.script_id=entry.script_id
				AND own.script_revision=entry.script_revision AND own.origin=entry.origin
				AND own.expires_at=entry.expires_at)
		)
		JOIN api_token_audit_events u ON u.id=own.agent_use_id
		WHERE entry.id=x.entry_id AND entry.device_id=x.device_id AND entry.script_id=x.script_id
		  AND entry.script_revision=x.script_revision AND entry.origin='run-now'
		  AND (own.closed_reason='answered' OR (own.closed_reason='expired' AND x.outcome='not-started'))
		  AND u.actor_token_id=(SELECT token_id FROM reader)
	)))`

const summarySelect = `SELECT s.id, s.name, s.description, s.latest_revision, r.interpreter, r.execution_context, s.created_at, s.archived_at,
	(SELECT count(*) FROM managed_script_assignments a WHERE a.script_id=s.id AND a.removed_at IS NULL
		AND (SELECT token_id FROM reader) IS NULL
		AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (SELECT 1 FROM access_scope sc WHERE sc.group_id = a.group_id))) AS assignments,
	(SELECT count(*) FROM (` + runHistory + `) x WHERE x.script_id=s.id AND ` + permittedResult + `
		AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
			SELECT 1 FROM access_scope sc
			JOIN device_groups g ON g.id = sc.group_id
			JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
			WHERE m.endpoint_id = x.device_id
		))) AS runs,
	(SELECT count(*) FROM (` + runHistory + `) x WHERE x.script_id=s.id AND x.failed AND ` + permittedResult + `
		AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
			SELECT 1 FROM access_scope sc
			JOIN device_groups g ON g.id = sc.group_id
			JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
			WHERE m.endpoint_id = x.device_id
		))) AS failed_runs,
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

// List returns live scripts, newest first. Group-limited script runners see
// only live scripts whose latest revision is approved by a live assignment,
// with counts narrowed to permitted groups and devices.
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
		scope, err := authorizeRead(ctx, tx, session, now, authz.ScriptsRun, "managedscript.list")
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
			SELECT fleet, group_id FROM public.access_rows($1::uuid, $2::uuid[], false, $4::uuid[])
		), reader AS (SELECT $5::uuid AS token_id) `+summarySelect+`
		WHERE s.archived_at IS NULL
		  AND (NOT $3 OR EXISTS(
			SELECT 1 FROM managed_script_assignments a
			WHERE a.script_id=s.id AND a.removed_at IS NULL AND a.approved_revision=s.latest_revision
		  ))
		ORDER BY s.created_at DESC, s.id`, scope.actor.Principal.UserID, scope.qualified, scope.restricted, scope.actor.TokenGroups, scope.selected)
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

// Get returns one script with its revisions and assignments. Group-limited
// script runners see only the approved latest revision without its body,
// scoped counts and permitted group assignments; unapproved or archived
// scripts answer ErrNotFound.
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
		scope, err := authorizeRead(ctx, tx, session, now, capability, "managedscript.get")
		if err != nil {
			return err
		}
		// One statement gives all detail the same snapshot. Stream history and
		// attach the ordered groups just once, not once per revision.
		revisions, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
			SELECT fleet, group_id FROM public.access_rows($3::uuid, $4::uuid[], false, $6::uuid[])
		), reader AS (SELECT $7::uuid AS token_id), summary AS MATERIALIZED (`+summarySelect+` WHERE s.id=$1
			AND (NOT $5 OR (s.archived_at IS NULL AND EXISTS(
				SELECT 1 FROM managed_script_assignments a
				WHERE a.script_id=s.id AND a.removed_at IS NULL AND a.approved_revision=s.latest_revision
			)))
		)
			SELECT summary.*, h.revision, h.created_at, h.interpreter, h.execution_context,
				CASE WHEN $5 THEN '' ELSE h.body END, h.parameters,
				h.timeout_milliseconds, h.output_bytes_per_stream,
				CASE WHEN h.revision=summary.latest_revision THEN (
					SELECT coalesce(json_agg(`+assignmentProjection+` ORDER BY g.name, a.group_id), '[]'::json)
					FROM managed_script_assignments a JOIN device_groups g ON g.id=a.group_id
					WHERE a.script_id=$1 AND a.removed_at IS NULL AND $7::uuid IS NULL
					  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (SELECT 1 FROM access_scope sc WHERE sc.group_id = a.group_id))
				) END,
				CASE WHEN NOT $5 AND h.revision=summary.latest_revision THEN (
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
				) WHEN h.revision=summary.latest_revision THEN '[]'::json END
			FROM summary JOIN managed_script_revisions h ON h.script_id=summary.id
			WHERE NOT $5 OR h.revision=summary.latest_revision
			ORDER BY h.revision DESC`, id, targetplatform.SkipReasonPlatform, scope.actor.Principal.UserID, scope.qualified, scope.restricted, scope.actor.TokenGroups, scope.selected)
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
		if scope.selected.Valid {
			// Assignment readiness is not a manual run result.
			return nil
		}
		for i := range script.AssignmentList {
			script.AssignmentList[i].AssignedAt = script.AssignmentList[i].AssignedAt.UTC()
		}
		for i := range script.PreviousAssignments {
			script.PreviousAssignments[i].AssignedAt = script.PreviousAssignments[i].AssignedAt.UTC()
		}
		if err := tx.QueryRow(ctx, `WITH access_scope AS MATERIALIZED (
			SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
		)
		SELECT count(*) FILTER (WHERE d.status IS NULL), count(*) FILTER (WHERE $1::uuid=ANY(w.left_out))
			FROM (SELECT DISTINCT m.endpoint_id AS id FROM managed_script_assignments a
				JOIN device_groups g ON g.id=a.group_id
				JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
				JOIN managed_endpoints e ON e.id=m.endpoint_id AND e.status='active' AND e.platform='macos'
				WHERE a.script_id=$1 AND a.removed_at IS NULL AND a.frequency IN ('once', 'recurring')
				  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (SELECT 1 FROM access_scope sc WHERE sc.group_id = a.group_id))) mac
			LEFT JOIN script_work_devices d ON d.device_id=mac.id
			LEFT JOIN script_work_documents w ON w.device_id=mac.id AND w.superseded_at IS NULL`, id, scope.actor.Principal.UserID, scope.qualified).Scan(&script.AgentUpdateNeeded, &script.WaitingForRoom); err != nil {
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
	if session.SelectedGrant != nil {
		return nil, ErrForbidden
	}
	waiting := []WaitingRun{}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		scope, err := authorizeRead(ctx, tx, session, now, authz.ScriptsRun, "managedscript.waiting")
		if err != nil {
			return err
		}
		if err := checkReadFilters(ctx, tx, scope, script, device, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
			SELECT fleet, group_id FROM public.access_rows($5::uuid, $6::uuid[], false, NULL::uuid[])
		)
		SELECT m.id, m.name, s.id, s.name, e.script_revision, e.trigger_kind, d.status_at
			FROM script_work_devices d
			JOIN managed_endpoints m ON m.id=d.device_id AND m.status='active'
			CROSS JOIN LATERAL jsonb_array_elements(d.status->'waiting') w
			JOIN script_work_documents x ON x.device_id=d.device_id AND x.superseded_at IS NULL
			JOIN script_work_entries e ON e.document_id=x.id AND e.entry_id::text=w->>'entryId'
			JOIN managed_scripts s ON s.id=e.script_id AND s.archived_at IS NULL
			WHERE w->>'reason'='no-signed-in-user' AND e.purpose='library' AND e.run_as='signed-in-user' AND e.not_after > $3
			  AND ($1::uuid IS NULL OR s.id=$1) AND ($2::uuid IS NULL OR m.id=$2)
			  AND `+visibleHistoryScript+`
			  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
				SELECT 1 FROM access_scope sc
				JOIN device_groups g ON g.id = sc.group_id
				JOIN device_group_memberships gm ON gm.group_id = g.id AND gm.revision = g.current_revision
				WHERE gm.endpoint_id = m.id
			  ))
			  AND NOT EXISTS (SELECT FROM script_work_runs r WHERE r.device_id=d.device_id AND r.entry_id=e.entry_id
				AND r.script_revision=e.script_revision AND r.received_at >= d.status_at)
			ORDER BY m.name, m.id, s.name, e.entry_id LIMIT $4`, script, device, now, limits.PageSize, scope.actor.Principal.UserID, scope.qualified)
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
// optionally only the failures. Group-limited callers see only permitted
// devices' runs and get ErrNotFound for hidden drafts or out-of-scope devices.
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
		runID, runOK := canonicalid.Parse(filter.BeforeRunID)
		deviceID, deviceOK := canonicalid.Parse(filter.BeforeDeviceID)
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
		scope, err := authorizeRead(ctx, tx, session, now, authz.ScriptsRun, "managedscript.runs.list")
		if err != nil {
			return err
		}
		if err := checkReadFilters(ctx, tx, scope, script, device, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
			SELECT fleet, group_id FROM public.access_rows($8::uuid, $9::uuid[], false, $10::uuid[])
		), reader AS (SELECT $11::uuid AS token_id)
		SELECT x.run_id, x.device_id, e.name, x.script_id, s.name, x.script_revision, x.trigger, x.started_at, x.duration_milliseconds, x.outcome,
			x.exit_code, x.signal, x.refusal_reason, x.failed, x.stdout_text, x.stdout_truncated, x.stderr_text, x.stderr_truncated, x.received_at, x.run_as, x.may_still_be_running
			FROM (`+runHistory+`) x
			JOIN managed_scripts s ON s.id=x.script_id
			JOIN managed_endpoints e ON e.id=x.device_id
			WHERE ($1::uuid IS NULL OR x.script_id=$1) AND ($2::uuid IS NULL OR x.device_id=$2) AND (NOT $3 OR x.failed)
			  AND `+permittedResult+`
			  AND `+visibleHistoryScript+`
			  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
				SELECT 1 FROM access_scope sc
				JOIN device_groups g ON g.id = sc.group_id
				JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
				WHERE m.endpoint_id = x.device_id
			  ))
			  AND ($4::timestamptz IS NULL OR x.received_at < $4
			       OR (x.received_at = $4 AND (x.run_id, x.device_id) > ($5::uuid, $6::uuid)))
			ORDER BY x.received_at DESC, x.run_id, x.device_id LIMIT $7`, script, device, filter.FailedOnly, before, beforeRun, beforeDevice, limit, scope.actor.Principal.UserID, scope.qualified, scope.actor.TokenGroups, scope.selected)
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

// ScheduledRuns returns pending scheduled one-off runs for one script, ordered
// by starts_at ascending, id ascending and bounded by existing page limits.
// Already handed-out, completed or expired requests are excluded.
func (s *Service) ScheduledRuns(ctx context.Context, session auth.Session, filter ScheduledRunFilter) ([]ScheduledRun, error) {
	if !s.ready(ctx) {
		return nil, ErrInvalid
	}
	scriptID, err := canonicalid.Read(filter.ScriptID)
	if err != nil {
		return nil, ErrInvalid
	}
	limit := filter.Limit
	if limit == 0 {
		limit = limits.PageSize
	}
	if limit < 0 || limit > limits.PageSize {
		return nil, ErrInvalid
	}
	var after, afterID any
	if filter.After != nil || filter.AfterID != "" {
		parsedID, ok := canonicalid.Parse(filter.AfterID)
		if filter.After == nil || !ok {
			return nil, ErrInvalid
		}
		after, afterID = filter.After.UTC(), parsedID
	}
	if session.SelectedGrant != nil {
		return nil, ErrForbidden
	}
	items := []ScheduledRun{}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		scope, err := authorizeRead(ctx, tx, session, now, authz.ScriptsRun, "managedscript.scheduled-runs.list")
		if err != nil {
			return err
		}
		if err := checkReadFilters(ctx, tx, scope, scriptID, nil, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
			SELECT fleet, group_id FROM public.access_rows($6::uuid, $7::uuid[], false, NULL::uuid[])
		)
		SELECT q.id, q.device_id, e.name, q.script_id, s.name, q.script_revision, q.requested_at, q.starts_at, q.expires_at
		FROM managed_script_run_requests q
		JOIN managed_scripts s ON s.id=q.script_id
		JOIN managed_endpoints e ON e.id=q.device_id
		WHERE q.script_id=$1
		  AND q.origin='run-now'
		  AND q.starts_at IS NOT NULL
		  AND q.completed_at IS NULL
		  AND q.expires_at > $2
		  AND NOT EXISTS (
			SELECT 1 FROM script_work_documents d
			JOIN script_work_entries w ON w.document_id=d.id
			WHERE d.device_id=q.device_id AND w.entry_id=q.id
		  )
		  AND `+visibleHistoryScript+`
		  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
			SELECT 1 FROM access_scope sc
			JOIN device_groups g ON g.id = sc.group_id
			JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
			WHERE m.endpoint_id = q.device_id
		  ))
		  AND ($3::timestamptz IS NULL OR q.starts_at > $3 OR (q.starts_at = $3 AND q.id > $4::uuid))
		ORDER BY q.starts_at, q.id
		LIMIT $5`, scriptID, now, after, afterID, limit, scope.actor.Principal.UserID, scope.qualified)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item ScheduledRun
			var id, deviceID, script uuid.UUID
			if err := rows.Scan(&id, &deviceID, &item.DeviceName, &script, &item.ScriptName, &item.ScriptRevision,
				&item.RequestedAt, &item.StartsAt, &item.ExpiresAt); err != nil {
				return ErrUnavailable
			}
			item.ID, item.DeviceID, item.ScriptID = id.String(), deviceID.String(), script.String()
			item.RequestedAt = item.RequestedAt.UTC()
			item.StartsAt = item.StartsAt.UTC()
			item.ExpiresAt = item.ExpiresAt.UTC()
			items = append(items, item)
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
