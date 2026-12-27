package managedscript

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// Service authors, assigns, runs and reads administrator scripts. Writing,
// approving, assigning and archiving need scripts.manage. Reading and running
// need scripts.run, whose holder can run only an approved revision. An Owner's
// agent credential holds both. The capability is rechecked in each transaction.
type Service struct {
	pool *pgxpool.Pool
}

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

type actor struct {
	user, session uuid.UUID
	agent         *auth.AgentGrant
	selected      *auth.SelectedGrant
}

func resolveScriptActor(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, capability authz.Capability, action string) (auth.Actor, error) {
	if session.SelectedGrant != nil {
		if capability != authz.ScriptsRun || session.AgentGrant != nil || session.ID != "" || session.ReadGrant != nil {
			return auth.Actor{}, auth.ErrSessionUnavailable
		}
		return auth.ResolveSelectedActor(ctx, tx, session, action)
	}
	return auth.ResolveActorForSession(ctx, tx, session, now, capability, auth.LockShare)
}

// authorize checks the capability on the exact browser session, or on the
// admitted agent use and its issuing Owner, inside tx. scripts.manage is always
// fleet-wide; targets restrict scripts.run when supplied.
func authorize(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, capability authz.Capability, targets ...devicescope.Target) (actor, error) {
	if session.SelectedGrant != nil {
		return actor{}, ErrForbidden
	}
	if session.AgentGrant != nil {
		user, err := canonicalid.Read(session.UserID)
		if err != nil || session.ID != "" {
			return actor{}, ErrForbidden
		}
		if err := auth.RequireAgentGrant(ctx, tx, session, capability, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return actor{}, ErrForbidden
			}
			return actor{}, ErrUnavailable
		}
		return actor{user: user, agent: session.AgentGrant}, nil
	}
	user, err := canonicalid.Read(session.UserID)
	sid, sidErr := canonicalid.Read(session.ID)
	if err != nil || sidErr != nil {
		return actor{}, ErrForbidden
	}
	if capability == authz.ScriptsManage {
		if err := auth.RequireFleetSessionCapability(ctx, tx, user, sid, now, authz.ScriptsManage, false); err != nil {
			return actor{}, ErrForbidden
		}
		return actor{user: user, session: sid}, nil
	}
	if len(targets) > 0 {
		if err := auth.RequireTargetedSessionCapability(ctx, tx, user, sid, now, capability, false, targets...); err != nil {
			return actor{}, ErrForbidden
		}
		return actor{user: user, session: sid}, nil
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, user, sid, now, capability); err != nil {
		return actor{}, ErrForbidden
	}
	return actor{user: user, session: sid}, nil
}

// managesScripts reports whether an active user holds fleet-wide scripts.manage.
// A user who can no longer sign in or who is group-limited holds nothing here.
func managesScripts(ctx context.Context, tx pgx.Tx, user uuid.UUID) (bool, error) {
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, user, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	allowed, err := auth.HasFleetCapability(ctx, tx, principal, authz.ScriptsManage)
	if err != nil {
		return false, ErrUnavailable
	}
	return allowed, nil
}

// revisionApproved reports whether a live assignment approves the revision.
func revisionApproved(ctx context.Context, tx pgx.Tx, script uuid.UUID, revision int64) (bool, error) {
	var approved bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_script_assignments WHERE script_id=$1 AND removed_at IS NULL AND approved_revision=$2)`, script, revision).Scan(&approved); err != nil {
		return false, ErrUnavailable
	}
	return approved, nil
}

// closeUnapprovedRuns ends the open runs that rely on an assignment's approval.
// A scripts.manage holder approved their own run, so it stays. A person whose role
// has changed since they asked may not have held it then, so theirs ends. The
// audit log says so on the database's clock, as the request does, and both sides
// hold the person's row, so a change after the request is dated after it. The
// capability is read first: a promotion that it shows is in the log by then. A run
// that expired is over already.
//
// A selected token always loses its request. runEntryID keeps the original
// entry stable if another requester still authorises the shared run.
func closeUnapprovedRuns(ctx context.Context, tx pgx.Tx, script uuid.UUID, now time.Time) error {
	rows, err := tx.Query(ctx, `SELECT q.id,q.requested_by_user_id,q.requested_at,q.device_id,q.expires_at,
		EXISTS (SELECT FROM api_token_audit_events u JOIN access_token_limits l ON l.token_id=u.actor_token_id WHERE u.id=q.agent_use_id),
		q.starts_at IS NOT NULL, q.episode_id IS NOT NULL
		FROM managed_script_run_requests q WHERE q.script_id=$1 AND q.origin='run-now' AND q.completed_at IS NULL AND q.expires_at>$2`, script, now)
	if err != nil {
		return ErrUnavailable
	}
	type request struct {
		ID, Requester uuid.UUID
		RequestedAt   time.Time
		Device        uuid.UUID
		Expires       time.Time
		Selected      bool
		Scheduled     bool
		Remediation   bool
	}
	type run struct {
		device  uuid.UUID
		expires time.Time
	}
	requests, err := pgx.CollectRows(rows, pgx.RowToStructByPos[request])
	if err != nil {
		return ErrUnavailable
	}
	manages, kept := map[uuid.UUID]bool{}, map[run]bool{}
	var unapproved []request
	for _, item := range requests {
		// Selected tokens and compliance remediation never borrow personal scripts.manage approval.
		if item.Selected || item.Remediation {
			unapproved = append(unapproved, item)
			continue
		}
		held, known := manages[item.Requester]
		if !known {
			if held, err = managesScripts(ctx, tx, item.Requester); err != nil {
				return err
			}
			manages[item.Requester] = held
		}
		if held {
			var roleChanged bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE subject_id=$1 AND event_type IN ('user.role.changed','scim.user.role-changed') AND occurred_at>=$2)`, item.Requester, item.RequestedAt).Scan(&roleChanged); err != nil {
				return ErrUnavailable
			}
			if !roleChanged {
				// Only coalesced immediate runs share authority across co-requesters.
				if !item.Scheduled {
					kept[run{item.Device, item.Expires.UTC()}] = true
				}
				continue
			}
		}
		unapproved = append(unapproved, item)
	}
	for _, item := range unapproved {
		if !item.Selected && !item.Scheduled && !item.Remediation && kept[run{item.Device, item.Expires.UTC()}] {
			given, err := handedOut(ctx, tx, item.Device, item.ID)
			if err != nil {
				return err
			}
			if given {
				continue
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET completed_at=$2,closed_reason='approval-ended' WHERE id=$1 AND completed_at IS NULL`, item.ID, now); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

// closeScriptRemediationEpisodes closes open pending remediation requests for
// script, records their access.delivery.decision audit rows, and ends open
// episodes in the same transaction. When onlyRemovedApproval is true, only
// episodes whose pinned approval_assignment_id has removed_at IS NOT NULL are
// affected.
func closeScriptRemediationEpisodes(ctx context.Context, tx pgx.Tx, script uuid.UUID, now time.Time, closedReason string, deliveryReason audit.AccessDeliveryDecisionReason, onlyRemovedApproval bool) error {
	// End attempt=0 parent rows before closing child attempts to preserve
	// parent-before-child lock order with sweepScriptRemediation and standingWork.
	if onlyRemovedApproval {
		if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests q SET episode_ended_at=GREATEST(q.requested_at, $2)
			FROM posture_script_actions a
			JOIN managed_script_assignments msa ON msa.id=a.approval_assignment_id
			WHERE q.script_id=$1 AND q.attempt=0 AND q.episode_ended_at IS NULL
			  AND a.policy_id=q.remediation_policy_id AND a.revision=q.remediation_revision
			  AND msa.removed_at IS NOT NULL`, script, now); err != nil {
			return ErrUnavailable
		}
	} else {
		if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET episode_ended_at=GREATEST(requested_at, $2)
			WHERE script_id=$1 AND attempt=0 AND episode_ended_at IS NULL`, script, now); err != nil {
			return ErrUnavailable
		}
	}
	var rows pgx.Rows
	var err error
	if onlyRemovedApproval {
		rows, err = tx.Query(ctx, `UPDATE managed_script_run_requests q
			SET completed_at=$2, closed_reason=CASE WHEN q.expires_at <= $2 THEN 'expired' ELSE $3 END
			FROM posture_script_actions a
			JOIN managed_script_assignments msa ON msa.id=a.approval_assignment_id
			WHERE q.script_id=$1 AND q.episode_id IS NOT NULL AND q.completed_at IS NULL
			  AND a.policy_id=q.remediation_policy_id AND a.revision=q.remediation_revision
			  AND msa.removed_at IS NOT NULL
			RETURNING q.id, q.device_id, q.requested_by_user_id, q.agent_use_id, q.closed_reason`,
			script, now, closedReason)
	} else {
		rows, err = tx.Query(ctx, `UPDATE managed_script_run_requests
			SET completed_at=$2, closed_reason=CASE WHEN expires_at <= $2 THEN 'expired' ELSE $3 END
			WHERE script_id=$1 AND episode_id IS NOT NULL AND completed_at IS NULL
			RETURNING id, device_id, requested_by_user_id, agent_use_id, closed_reason`,
			script, now, closedReason)
	}
	if err != nil {
		return ErrUnavailable
	}
	type closedRow struct {
		id, device uuid.UUID
		requester  uuid.NullUUID
		tokenUse   uuid.NullUUID
		reason     string
	}
	closed, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (closedRow, error) {
		var item closedRow
		err := row.Scan(&item.id, &item.device, &item.requester, &item.tokenUse, &item.reason)
		return item, err
	})
	if err != nil {
		return ErrUnavailable
	}
	if len(closed) == 0 {
		return nil
	}
	entries := make([]audit.Entry, 0, len(closed))
	for _, item := range closed {
		reason := deliveryReason
		if item.reason == "expired" {
			reason = audit.AccessDeliveryExpired
		}
		entry, err := audit.NewAccessDeliveryDecision(audit.AccessDeliveryDecisionFact{
			Actor:     item.requester,
			RequestID: item.id,
			Target:    item.device,
			TokenUse:  item.tokenUse,
			Reason:    reason,
			At:        now.UTC(),
		})
		if err != nil {
			return ErrUnavailable
		}
		entries = append(entries, entry)
	}
	if audit.NewPostgresAppender().AppendSet(ctx, tx, entries) != nil {
		return ErrUnavailable
	}
	return nil
}

// hasAsked reports whether the caller already has a row in an open immediate run,
// made in the same way: in person, or with the same credential, and returns that
// row's ID. A row from before a change of role does not count, because it may
// have relied on someone else's approval. Scheduled and remediation rows never
// coalesce with immediate runs.
func hasAsked(ctx context.Context, tx pgx.Tx, who actor, script, device uuid.UUID, revision int64, expires time.Time) (uuid.UUID, bool, error) {
	var credential uuid.NullUUID
	if who.agent != nil {
		credential = uuid.NullUUID{UUID: who.agent.TokenID, Valid: true}
	} else if who.selected != nil {
		credential = uuid.NullUUID{UUID: who.selected.TokenID, Valid: true}
	}
	var existing uuid.UUID
	err := tx.QueryRow(ctx, `SELECT q.id FROM managed_script_run_requests q
		WHERE q.device_id=$1 AND q.script_id=$2 AND q.script_revision=$3 AND q.origin='run-now' AND q.starts_at IS NULL AND q.episode_id IS NULL
		AND q.expires_at=$4 AND q.completed_at IS NULL AND q.requested_by_user_id=$5
		AND (SELECT actor_token_id FROM api_token_audit_events WHERE id=`+requestAgentUse+`) IS NOT DISTINCT FROM $6::uuid
		AND NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.subject_id=$5 AND e.event_type IN ('user.role.changed','scim.user.role-changed') AND e.occurred_at>=q.requested_at)
		ORDER BY q.requested_at, q.id LIMIT 1`,
		device, script, revision, expires, who.user, credential).Scan(&existing)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, ErrUnavailable
	}
	return existing, true, nil
}

func (a actor) fact(event audit.FoundationEventName, script uuid.UUID, at time.Time) audit.ManagedScript {
	fact := audit.ManagedScript{Event: event, Actor: a.user, Script: script, At: at.UTC()}
	if a.agent != nil {
		fact.AgentCredential, fact.AgentUse = a.agent.TokenID, a.agent.UseID
	} else if a.selected != nil {
		// The existing audit shape has one credential arm for token ID and use.
		fact.AgentCredential, fact.AgentUse = a.selected.TokenID, a.selected.UseID
	} else {
		fact.Session = a.session
	}
	return fact
}

func appendAudit(ctx context.Context, tx pgx.Tx, fact audit.ManagedScript) error {
	entry, err := audit.NewManagedScript(fact)
	if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

func uniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (s *Service) ready(ctx context.Context) bool { return s != nil && s.pool != nil && ctx != nil }

// Create adds a script with its first revision.
func (s *Service) Create(ctx context.Context, session auth.Session, input CreateInput) (Script, error) {
	if !s.ready(ctx) || !validName(input.Name) || !validDescription(input.Description) {
		return Script{}, ErrInvalid
	}
	if err := input.validate(); err != nil {
		return Script{}, err
	}
	id := uuid.New()
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		who, err := authorize(ctx, tx, session, now, authz.ScriptsManage)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO managed_scripts(id,name,description,created_by_user_id,created_at,latest_revision) VALUES($1,$2,$3,$4,$5,1)`, id, input.Name, input.Description, who.user, now); err != nil {
			if uniqueViolation(err) {
				return ErrConflict
			}
			return ErrUnavailable
		}
		if err := insertRevision(ctx, tx, id, 1, input.Draft, who.user, now); err != nil {
			return err
		}
		fact := who.fact(audit.ManagedScriptRevisionCreated, id, now)
		fact.Revision = 1
		if err := appendAudit(ctx, tx, fact); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Script{}, err
	}
	return s.get(ctx, session, id.String(), authz.ScriptsManage)
}

func insertRevision(ctx context.Context, tx pgx.Tx, script uuid.UUID, revision int64, draft Draft, user uuid.UUID, now time.Time) error {
	parameters := draft.Parameters
	if parameters == nil {
		parameters = []Parameter{}
	}
	encoded, err := json.Marshal(parameters)
	if err != nil {
		return ErrInvalid
	}
	if _, err := tx.Exec(ctx, `INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		script, revision, draft.Interpreter, draft.ExecutionContext, draft.Body, encoded, draft.TimeoutMilliseconds, draft.OutputBytesPerStream, user, now); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Revise adds an immutable revision. Approval never transfers to another
// revision, so the script's assignments end until someone approves the new one.
func (s *Service) Revise(ctx context.Context, session auth.Session, scriptID string, draft Draft) (Script, error) {
	id, err := canonicalid.Read(scriptID)
	if !s.ready(ctx) || err != nil {
		return Script{}, ErrInvalid
	}
	if err := draft.validate(); err != nil {
		return Script{}, err
	}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		who, err := authorize(ctx, tx, session, now, authz.ScriptsManage)
		if err != nil {
			return err
		}
		var latest int64
		if err := tx.QueryRow(ctx, `SELECT latest_revision FROM managed_scripts WHERE id=$1 AND archived_at IS NULL FOR UPDATE`, id).Scan(&latest); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		if latest >= 9007199254740991 {
			return ErrConflict
		}
		tag, err := tx.Exec(ctx, `UPDATE managed_script_assignments SET removed_at=$2 WHERE script_id=$1 AND removed_at IS NULL`, id, now)
		if err != nil {
			return ErrUnavailable
		}
		if tag.RowsAffected() > 0 {
			if err := appendAudit(ctx, tx, who.fact(audit.ManagedScriptAssignmentChange, id, now)); err != nil {
				return err
			}
		}
		// A replacement revision ends approval of the previous library
		// work, including a Run now approved by its own requester, and ends
		// open compliance remediation episodes pinned to the old revision.
		if err := closeScriptRemediationEpisodes(ctx, tx, id, now, "approval-ended", audit.AccessDeliveryApprovalEnded, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET completed_at=$2,closed_reason='approval-ended'
			WHERE script_id=$1 AND origin IN ('run-now','retry') AND completed_at IS NULL AND expires_at>$2`, id, now); err != nil {
			return ErrUnavailable
		}
		next := latest + 1
		if err := insertRevision(ctx, tx, id, next, draft, who.user, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_scripts SET latest_revision=$2 WHERE id=$1`, id, next); err != nil {
			return ErrUnavailable
		}
		fact := who.fact(audit.ManagedScriptRevisionCreated, id, now)
		fact.Revision = next
		if err := appendAudit(ctx, tx, fact); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Script{}, err
	}
	return s.get(ctx, session, scriptID, authz.ScriptsManage)
}

// Archive withdraws a script: its assignments end and it is no longer
// delivered. Its revisions and every recorded run stay.
func (s *Service) Archive(ctx context.Context, session auth.Session, scriptID string) error {
	id, err := canonicalid.Read(scriptID)
	if !s.ready(ctx) || err != nil {
		return ErrInvalid
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		who, err := authorize(ctx, tx, session, now, authz.ScriptsManage)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE managed_scripts SET archived_at=$2 WHERE id=$1 AND archived_at IS NULL`, id, now)
		if err != nil {
			return ErrUnavailable
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_script_assignments SET removed_at=$2 WHERE script_id=$1 AND removed_at IS NULL`, id, now); err != nil {
			return ErrUnavailable
		}
		if err := closeScriptRemediationEpisodes(ctx, tx, id, now, "archived", audit.AccessDeliveryArchived, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET completed_at=$2,closed_reason='archived' WHERE script_id=$1 AND completed_at IS NULL`, id, now); err != nil {
			return ErrUnavailable
		}
		if err := appendAudit(ctx, tx, who.fact(audit.ManagedScriptAssignmentChange, id, now)); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}

// validateDeliveryTarget runs after locking the script. Every revision needs its
// own approval, so a stale editor cannot opt in a revision published in the
// meantime. A stored revision that today's rules refuse runs nowhere, such as one
// written for a retired context or under an older parameter name rule: publish a
// new one.
func validateDeliveryTarget(ctx context.Context, tx pgx.Tx, id uuid.UUID, revision int64, approvals ...int64) error {
	var target Draft
	var parameters []byte
	if err := tx.QueryRow(ctx, `SELECT interpreter, execution_context, body, parameters, timeout_milliseconds, output_bytes_per_stream
		FROM managed_script_revisions WHERE script_id=$1 AND revision=$2`, id, revision).Scan(&target.Interpreter, &target.ExecutionContext, &target.Body, &parameters, &target.TimeoutMilliseconds, &target.OutputBytesPerStream); err != nil {
		return ErrUnavailable
	}
	if json.Unmarshal(parameters, &target.Parameters) != nil {
		return ErrInvalid
	}
	if err := target.validate(); err != nil {
		return err
	}
	for _, approved := range approvals {
		if approved != revision {
			return ErrInvalid
		}
	}
	return nil
}

// SetAssignments replaces the script's group assignments. A device belongs to
// a group at the group's current revision, so a membership change moves the
// script with it. When a device is in several assigned groups the recurring
// assignment with the shortest interval applies.
func (s *Service) SetAssignments(ctx context.Context, session auth.Session, scriptID string, inputs []AssignmentInput) ([]Assignment, error) {
	id, err := canonicalid.Read(scriptID)
	if !s.ready(ctx) || err != nil || len(inputs) > limits.AssignmentGroups {
		return nil, ErrInvalid
	}
	groups := map[uuid.UUID]bool{}
	parsed := make([]uuid.UUID, len(inputs))
	for i, input := range inputs {
		group, err := canonicalid.Read(input.GroupID)
		if err != nil || groups[group] || input.validate() != nil {
			return nil, ErrInvalid
		}
		groups[group] = true
		parsed[i] = group
	}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		who, err := authorize(ctx, tx, session, now, authz.ScriptsManage)
		if err != nil {
			return err
		}
		var revision int64
		if err := tx.QueryRow(ctx, `SELECT latest_revision FROM managed_scripts WHERE id=$1 AND archived_at IS NULL FOR UPDATE`, id).Scan(&revision); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		if len(inputs) > 0 {
			approvals := make([]int64, len(inputs))
			for i, input := range inputs {
				approvals[i] = input.ApprovedRevision
			}
			if err := validateDeliveryTarget(ctx, tx, id, revision, approvals...); err != nil {
				return err
			}
		}
		for _, group := range parsed {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_groups WHERE id=$1)`, group).Scan(&exists); err != nil {
				return ErrUnavailable
			}
			if !exists {
				return ErrNotFound
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_script_assignments SET removed_at=$2 WHERE script_id=$1 AND removed_at IS NULL`, id, now); err != nil {
			return ErrUnavailable
		}
		for i, input := range inputs {
			var interval any
			if input.Frequency == FrequencyRecurring {
				interval = input.IntervalSeconds
			}
			// The approval was checked under the script lock above.
			if _, err := tx.Exec(ctx, `INSERT INTO managed_script_assignments(id,script_id,group_id,frequency,interval_seconds,retry_count,assigned_by_user_id,assigned_at,approved_revision)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				uuid.New(), id, parsed[i], input.Frequency, interval, input.RetryCount, who.user, now, input.ApprovedRevision); err != nil {
				return ErrUnavailable
			}
		}
		// Close each open retry that the new assignments no longer allow, so a
		// later approval cannot revive it. An unrelated edit keeps the rest.
		if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests q SET completed_at=$2,closed_reason='approval-ended' WHERE q.script_id=$1 AND q.origin='retry' AND q.completed_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM managed_script_assignments a
			JOIN device_groups g ON g.id=a.group_id
			JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=q.device_id
			WHERE a.script_id=q.script_id AND a.removed_at IS NULL AND a.frequency IN ('once', 'recurring') AND a.retry_count>0
			AND a.approved_revision=q.script_revision)`, id, now); err != nil {
			return ErrUnavailable
		}
		// Close each open remediation request and end its episode when its
		// pinned approval assignment was removed by this edit. Never substitute
		// a replacement assignment or personal scripts.manage approval.
		if err := closeScriptRemediationEpisodes(ctx, tx, id, now, "approval-ended", audit.AccessDeliveryApprovalEnded, true); err != nil {
			return err
		}
		approved, err := revisionApproved(ctx, tx, id, revision)
		if err != nil {
			return err
		}
		if !approved {
			if err := closeUnapprovedRuns(ctx, tx, id, now); err != nil {
				return err
			}
		}
		fact := who.fact(audit.ManagedScriptAssignmentChange, id, now)
		fact.GroupCount = len(inputs)
		if err := appendAudit(ctx, tx, fact); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	script, err := s.get(ctx, session, scriptID, authz.ScriptsManage)
	if err != nil {
		return nil, err
	}
	return script.AssignmentList, nil
}

// RunNow queues one immediate run of the script's latest revision on each chosen
// device. The delivery is its own once-only entry under a fresh id, so it never
// collides with the script's scheduled entry. A device that already has an
// immediate run of this script queued keeps that request, and the caller's own
// row joins it, so the run lasts while anyone who asked for it still could. A
// revision runs only when approvedRevision names it. From a scripts.manage holder
// that is an approval, for this request and no group. Anyone else can only name a
// revision that a live assignment already approves, on any device they may reach.
func (s *Service) RunNow(ctx context.Context, session auth.Session, scriptID string, deviceIDs []string, approvedRevision int64) ([]RunRequest, error) {
	return s.queueRun(ctx, session, scriptID, deviceIDs, approvedRevision, nil)
}

// ScheduleRun queues one future one-off run of the script's latest revision on
// each chosen device, delivered no earlier than startsAt with expiry counted
// from startsAt. Each scheduled request is isolated under its own ID and never
// coalesces with immediate, other scheduled or remediation requests.
func (s *Service) ScheduleRun(ctx context.Context, session auth.Session, scriptID string, deviceIDs []string, approvedRevision int64, startsAt time.Time) ([]RunRequest, error) {
	if startsAt.IsZero() {
		return nil, ErrInvalid
	}
	at := startsAt.UTC()
	return s.queueRun(ctx, session, scriptID, deviceIDs, approvedRevision, &at)
}

func (s *Service) queueRun(ctx context.Context, session auth.Session, scriptID string, deviceIDs []string, approvedRevision int64, startsAt *time.Time) ([]RunRequest, error) {
	id, err := canonicalid.Read(scriptID)
	if !s.ready(ctx) || err != nil || len(deviceIDs) == 0 || len(deviceIDs) > limits.RunNowDevices {
		return nil, ErrInvalid
	}
	if startsAt != nil && startsAt.IsZero() {
		return nil, ErrInvalid
	}
	devices := make([]uuid.UUID, 0, len(deviceIDs))
	deviceTexts := make([]string, 0, len(deviceIDs))
	seen := map[uuid.UUID]bool{}
	for _, value := range deviceIDs {
		device, err := canonicalid.Read(value)
		if err != nil || seen[device] {
			return nil, ErrInvalid
		}
		seen[device] = true
		devices = append(devices, device)
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].String() < devices[j].String() })
	for _, device := range devices {
		deviceTexts = append(deviceTexts, device.String())
	}
	requests := make([]RunRequest, 0, len(devices))
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		targets := make([]devicescope.Target, len(devices))
		for i, device := range devices {
			targets[i] = devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device}
		}
		if session.AgentGrant != nil && session.ID != "" {
			return ErrForbidden
		}
		resolved, err := resolveScriptActor(ctx, tx, session, now, authz.ScriptsRun, "scripts:run")
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return ErrUnavailable
		}
		var who actor
		if session.SelectedGrant != nil {
			who = actor{user: resolved.Principal.UserID, selected: session.SelectedGrant}
		} else if session.AgentGrant != nil {
			who = actor{user: resolved.Principal.UserID, agent: session.AgentGrant}
		} else {
			sid, sidErr := canonicalid.Read(session.ID)
			if sidErr != nil {
				return ErrForbidden
			}
			who = actor{user: resolved.Principal.UserID, session: sid}
		}
		decision, err := auth.Decide(ctx, tx, resolved, auth.OperationFor("managedscript.run-now", authz.FleetRead, authz.ScriptsRun), targets...)
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		assignmentByDevice := make(map[uuid.UUID]uuid.NullUUID, len(decision.Evidence))
		for _, ev := range decision.Evidence {
			assignmentByDevice[ev.Target.ID] = ev.Assignment
		}
		var revision int64
		if err := tx.QueryRow(ctx, `SELECT latest_revision FROM managed_scripts s WHERE id=$1 AND archived_at IS NULL
			AND (NOT $2 OR EXISTS (SELECT FROM managed_script_assignments a
				WHERE a.script_id=s.id AND a.removed_at IS NULL AND a.approved_revision=s.latest_revision)) FOR SHARE`, id, who.selected != nil).Scan(&revision); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		if err := validateDeliveryTarget(ctx, tx, id, revision, approvedRevision); err != nil {
			return err
		}
		// Resolve approval for the immutable revision separately from target
		// coverage. Any live assignment naming this exact revision approves it;
		// without one, only a fleet-wide scripts.manage holder may grant a
		// one-off approval for this request alone.
		var approvalID uuid.NullUUID
		var approvingAssignment uuid.UUID
		err = tx.QueryRow(ctx, `SELECT a.id FROM managed_script_assignments a
			WHERE a.script_id=$1 AND a.removed_at IS NULL AND a.approved_revision=$2
			ORDER BY a.id LIMIT 1 FOR SHARE`, id, revision).Scan(&approvingAssignment)
		switch {
		case err == nil:
			approvalID = uuid.NullUUID{UUID: approvingAssignment, Valid: true}
		case errors.Is(err, pgx.ErrNoRows):
			if who.selected != nil {
				return ErrNotFound
			}
			manageDecision, err := auth.Decide(ctx, tx, resolved, auth.OperationFor("managedscript.run-now.manage", authz.FleetRead, authz.ScriptsRun, authz.ScriptsManage))
			if err != nil {
				return ErrUnavailable
			}
			if manageDecision.Result != auth.Permit {
				return ErrForbidden
			}
		default:
			return ErrUnavailable
		}
		var active, unable int
		// The lock orders this against each Mac's fetch and report, which take the
		// Mac's row first, so a run cannot be answered while someone joins it.
		if err := tx.QueryRow(ctx, `WITH mac AS MATERIALIZED (SELECT platform FROM managed_endpoints
			WHERE id = ANY($1::uuid[]) AND status='active' ORDER BY id FOR NO KEY UPDATE)
			SELECT count(*), count(*) FILTER (WHERE platform='linux') FROM mac`, deviceTexts).Scan(&active, &unable); err != nil {
			return ErrUnavailable
		}
		if active != len(devices) {
			return ErrNotFound
		}
		if unable > 0 {
			// Name the platform when that is why; otherwise the Mac's agent
			// cannot take scripts yet.
			if err := targetplatform.RequireNoLinux(ctx, tx, devices); errors.Is(err, targetplatform.ErrLinux) {
				return fmt.Errorf("%w: %w", ErrInvalid, err)
			}
			return ErrInvalid
		}
		// Stamp the request after the device lock so a concurrent join cannot
		// sort before the run whose ID has already been returned.
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		tokenUse := session.TokenUseID()
		if who.selected != nil && !tokenUse.Valid {
			return ErrForbidden
		}
		var scheduledStart *time.Time
		expires := now.Add(time.Duration(limits.RunNowWindowSeconds) * time.Second)
		if startsAt != nil {
			var roundedStart, roundedExpires time.Time
			var valid bool
			err := tx.QueryRow(ctx, `SELECT s, e, isfinite(s) AND isfinite(e) AND $2::timestamptz < s AND s < e
				FROM (SELECT $1::timestamptz AS s, $1::timestamptz + ($3::bigint * interval '1 second') AS e) t`,
				startsAt.UTC(), now, limits.RunNowWindowSeconds).Scan(&roundedStart, &roundedExpires, &valid)
			if err != nil {
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == "22008" {
					return ErrInvalid
				}
				return ErrUnavailable
			}
			if !valid {
				return ErrInvalid
			}
			startUTC := roundedStart.UTC()
			scheduledStart = &startUTC
			expires = roundedExpires.UTC()
		}
		auditEntries := make([]audit.Entry, 0, len(devices)+1)
		for _, device := range devices {
			var request RunRequest
			var requestID uuid.UUID
			row := uuid.New()
			auditRequestID := row
			if scheduledStart != nil {
				startCopy := *scheduledStart
				requestID, request.ScriptRevision, request.StartsAt, request.ExpiresAt = row, revision, &startCopy, expires
				if _, err := tx.Exec(ctx, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,starts_at,expires_at,agent_use_id) VALUES($1,$2,$3,$4,'run-now',$5,$6,$7,$8,$9)`,
					row, id, revision, device, who.user, now, startCopy, expires, tokenUse); err != nil {
					return ErrUnavailable
				}
			} else {
				err := tx.QueryRow(ctx, `SELECT id, script_revision, expires_at FROM managed_script_run_requests
					WHERE device_id=$1 AND script_id=$2 AND origin='run-now' AND starts_at IS NULL AND episode_id IS NULL
					  AND completed_at IS NULL AND expires_at > $3 AND script_revision=$4
					ORDER BY requested_at,id LIMIT 1`,
					device, id, now.Add(requestLead()), revision).Scan(&requestID, &request.ScriptRevision, &request.ExpiresAt)
				existingRow, asked := uuid.Nil, false
				if errors.Is(err, pgx.ErrNoRows) {
					requestID, request.ScriptRevision, request.ExpiresAt = row, revision, expires
				} else if err != nil {
					return ErrUnavailable
				} else if existingRow, asked, err = hasAsked(ctx, tx, who, id, device, revision, request.ExpiresAt); err != nil {
					return err
				}
				if err == nil {
					requestID, err = runEntryID(ctx, tx, device, id, revision, request.ExpiresAt)
					if err != nil {
						return err
					}
				}
				if !asked {
					if _, err := tx.Exec(ctx, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at,agent_use_id) VALUES($1,$2,$3,$4,'run-now',$5,$6,$7,$8)`,
						row, id, revision, device, who.user, now, request.ExpiresAt, tokenUse); err != nil {
						return ErrUnavailable
					}
				} else if existingRow != uuid.Nil {
					auditRequestID = existingRow
				} else {
					auditRequestID = requestID
				}
			}
			decisionEntry, err := audit.NewManagedScriptRunDecision(audit.ManagedScriptRunDecision{
				Actor:      who.user,
				RequestID:  auditRequestID,
				Target:     device,
				Assignment: assignmentByDevice[device],
				Approval:   approvalID,
				TokenUse:   tokenUse,
				At:         now,
			})
			if err != nil {
				return ErrUnavailable
			}
			auditEntries = append(auditEntries, decisionEntry)
			request.ID, request.DeviceID = requestID.String(), device.String()
			request.ExpiresAt = request.ExpiresAt.UTC()
			requests = append(requests, request)
		}
		rows, err := tx.Query(ctx, `SELECT device_id::text FROM script_work_devices WHERE device_id = ANY($1::uuid[]) AND status IS NOT NULL`, deviceTexts)
		if err != nil {
			return ErrUnavailable
		}
		able, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return ErrUnavailable
		}
		for i := range requests {
			requests[i].AgentUpdateNeeded = !slices.Contains(able, requests[i].DeviceID)
		}
		fact := who.fact(audit.ManagedScriptRunRequested, id, now)
		fact.Revision, fact.DeviceCount = revision, len(devices)
		if err := appendAudit(ctx, tx, fact); err != nil {
			return err
		}
		if len(auditEntries) > 0 && audit.NewPostgresAppender().AppendSet(ctx, tx, auditEntries) != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return requests, nil
}

// CancelScheduledRun cancels one pending scheduled one-off run before it is
// handed out to its Mac. It takes the endpoint lock before the request lock to
// serialise against device fetches, rechecks that the request is still open,
// unexpired and not handed out, and records both the cancellation and terminal
// audit facts in the same transaction.
func (s *Service) CancelScheduledRun(ctx context.Context, session auth.Session, scriptID, requestID string) error {
	scriptUUID, scriptErr := canonicalid.Read(scriptID)
	requestUUID, reqErr := canonicalid.Read(requestID)
	if !s.ready(ctx) || scriptErr != nil || reqErr != nil {
		return ErrInvalid
	}
	if session.SelectedGrant != nil || (session.AgentGrant != nil && session.ID != "") {
		return ErrForbidden
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		scope, err := authorizeRead(ctx, tx, session, now, authz.ScriptsRun, "managedscript.scheduled-run.cancel")
		if err != nil {
			return err
		}
		var deviceID uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT device_id FROM managed_script_run_requests
			WHERE id=$1 AND script_id=$2 AND origin='run-now' AND starts_at IS NOT NULL`, requestUUID, scriptUUID).Scan(&deviceID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		decision, err := auth.Decide(ctx, tx, scope.actor, auth.OperationFor("managedscript.scheduled-run.cancel", authz.FleetRead, authz.ScriptsRun),
			devicescope.Target{Kind: devicescope.TargetEndpoint, ID: deviceID})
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
		if scope.restricted {
			if err := checkReadFilters(ctx, tx, scope, scriptUUID, nil, false); err != nil {
				return err
			}
		}
		// Match device fetch lock order: endpoint first, then request row.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM managed_endpoints WHERE id=$1 FOR NO KEY UPDATE`, deviceID); err != nil {
			return ErrUnavailable
		}
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		var expiresAt time.Time
		var completedAt *time.Time
		if err := tx.QueryRow(ctx, `SELECT expires_at, completed_at FROM managed_script_run_requests
			WHERE id=$1 AND script_id=$2 AND device_id=$3 AND origin='run-now' AND starts_at IS NOT NULL FOR UPDATE`,
			requestUUID, scriptUUID, deviceID).Scan(&expiresAt, &completedAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		if completedAt != nil || !expiresAt.After(now) {
			return ErrConflict
		}
		given, err := handedOut(ctx, tx, deviceID, requestUUID)
		if err != nil {
			return err
		}
		if given {
			return ErrConflict
		}
		tag, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET completed_at=$2, closed_reason='cancelled'
			WHERE id=$1 AND completed_at IS NULL`, requestUUID, now)
		if err != nil {
			return ErrUnavailable
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		cancelledEntry, err := audit.NewOperationScheduleCancelled(scope.actor.Principal.UserID.String(), requestUUID.String(), now.UTC())
		if err != nil {
			return ErrUnavailable
		}
		terminalEntry, err := audit.NewOperationTargetTerminal(audit.Server(), requestUUID.String(), deviceID.String(),
			audit.OperationTargetCancelled, audit.OperationTerminalCancelled, now.UTC())
		if err != nil {
			return ErrUnavailable
		}
		appender := audit.NewPostgresAppender()
		if appender.Append(ctx, tx, cancelledEntry) != nil || appender.Append(ctx, tx, terminalEntry) != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, requestUUID.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}
