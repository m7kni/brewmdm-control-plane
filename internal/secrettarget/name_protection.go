package secrettarget

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

// NameTemplateKey is shared with the runtime setting registry. The empty
// template and the reset marker have no variable dependencies.
const NameTemplateKey = "mdm.ade.deviceNameTemplate"

// DirectoryLink selects the person whose directory facts supply a rule or name.
const DirectoryLink = "directory"

// Dependencies run from rule facts to their inputs. An empty variable
// means the dependency is unconditional. The template renderer substitutes
// each variable once, so literal input text never adds another dependency.
var accessDependencies = []struct{ fact, input, variable string }{
	{"device_name", NameTemplateKey, ""},
	{"hostname", NameTemplateKey, ""},
	{NameTemplateKey, "serial_number", "{{SERIAL}}"},
	{NameTemplateKey, "hardware_model", "{{MODEL}}"},
	{NameTemplateKey, "asset_tag", "{{ASSET_TAG}}"},
	{NameTemplateKey, DirectoryLink, "{{ASSIGNED_USER}}"},
	{AssignedDirectoryGroupFact, DirectoryLink, ""},
	{AssignedDirectoryDepartmentFact, DirectoryLink, ""},
	{AssignedDirectoryTitleFact, DirectoryLink, ""},
}

func includeDependencies(facts map[string]bool, template string) {
	for {
		changed := false
		for _, d := range accessDependencies {
			if facts[d.fact] && !facts[d.input] && strings.Contains(template, d.variable) {
				facts[d.input] = true
				changed = true
			}
		}
		if !changed {
			return
		}
	}
}

// NameProtection tracks the direct and derived inputs active before an edit.
// The writer lease spans both observations and the cancellation.
type NameProtection struct{ inputs map[string]bool }

func ReadNameProtection(ctx context.Context, tx pgx.Tx) (NameProtection, error) {
	facts, template, err := readAccessFacts(ctx, tx)
	if err != nil {
		return NameProtection{}, err
	}
	// Start from names alone. A direct asset tag or directory predicate
	// does not by itself turn on a naming dependency.
	names := map[string]bool{"device_name": facts["device_name"], "hostname": facts["hostname"]}
	includeDependencies(names, template)
	return NameProtection{inputs: names}, nil
}

// CloseNewlyProtectedRenames checks rule and template changes. Every
// limited requester sees the same union of protected facts. These edits
// leave the requester set and the published device rosters unchanged.
func (before NameProtection) CloseNewlyProtectedRenames(ctx context.Context, tx pgx.Tx, actor uuid.UUID, at time.Time) error {
	return before.closeRenames(ctx, tx, actor, at, uuid.Nil)
}

// CloseRenamesAfterScopeChange always rechecks the person whose scope was
// assigned, even when every fact was already protected for other people.
// The caller holds the group writer lease and the subject's user row.
func (before NameProtection) CloseRenamesAfterScopeChange(ctx context.Context, tx pgx.Tx, actor, subject uuid.UUID, at time.Time) error {
	return before.closeRenames(ctx, tx, actor, at, subject)
}

// Match Settings.Enqueue: only iPhone and iPad delegate the rename.
// Both protected name inputs require fleet-wide remote operations in AccessFacts.
func (after NameProtection) permitsRename(ctx context.Context, tx pgx.Tx, principal auth.Principal, os string, enrolment uuid.UUID) (bool, error) {
	op := auth.OperationFor("mdm.settings.rename", authz.MDMRemoteOperations)
	if os != "iOS" {
		op = auth.Operation{
			Key:   "mdm.settings.rename.owner",
			AnyOf: []auth.Requirement{{Presets: authz.StructuralOwnerPresets()}},
		}
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, op, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
	if err != nil || decision.Result != auth.Permit {
		return false, err
	}
	if nameRestricted(after.inputs, os == "macOS") {
		return auth.HasFleetCapability(ctx, tx, principal, authz.MDMRemoteOperations)
	}
	return true, nil
}

func (before NameProtection) closeRenames(ctx context.Context, tx pgx.Tx, actor uuid.UUID, at time.Time, subject uuid.UUID) error {
	after, err := ReadNameProtection(ctx, tx)
	if err != nil {
		return err
	}
	var activated bool
	for input, active := range after.inputs {
		if active && !before.inputs[input] {
			activated = true
			break
		}
	}
	if !activated && subject == uuid.Nil {
		return nil
	}

	// Automatic renders have no receipt. Resolve each requester once and
	// decide once per enrolment, independently of the original session.
	rows, err := tx.Query(ctx, `WITH requests AS (
 SELECT r.actor_user_id,convert_from(r.response_json,'UTF8')::jsonb AS receipt
 FROM mdm_settings_command_receipts r WHERE $1::boolean OR r.actor_user_id=$2::uuid
 )
 SELECT r.actor_user_id,q.enrolment_id,COALESCE(target.operating_system,''),array_agg(q.id)
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 JOIN requests r ON r.receipt->>'commandUuid'=c.command_uuid
 JOIN mdm_enrolment_validation_target target ON target.enrolment_id=(r.receipt->>'enrolmentId')::uuid
 WHERE c.request_type='Settings' AND r.receipt->>'item'='DeviceName'
 AND target.enrolment_id=q.enrolment_id
 AND q.state='queued' AND q.attempts=0 AND q.sent_at IS NULL
 GROUP BY r.actor_user_id,q.enrolment_id,target.operating_system
 ORDER BY r.actor_user_id`, activated, subject)
	if err != nil {
		return err
	}
	type pending struct {
		requester, enrolment uuid.UUID
		os                   string
		ids                  []uuid.UUID
	}
	requests, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (pending, error) {
		var r pending
		err := row.Scan(&r.requester, &r.enrolment, &r.os, &r.ids)
		return r, err
	})
	if err != nil {
		return err
	}
	var requester uuid.UUID
	var principal auth.Principal
	var denied []uuid.UUID
	for _, r := range requests {
		if r.requester != requester {
			requester = r.requester
			// Only the scope writer already owns the subject's user lock.
			mode := auth.LockNone
			if requester == subject {
				mode = auth.LockShare
			}
			principal, err = auth.ResolveActiveUserPrincipal(ctx, tx, requester, mode)
			if err != nil && !errors.Is(err, auth.ErrSessionUnavailable) {
				return err
			}
		}
		allowed, err := after.permitsRename(ctx, tx, principal, r.os, r.enrolment)
		if err != nil {
			return err
		}
		if !allowed {
			denied = append(denied, r.ids...)
		}
	}
	if len(denied) == 0 {
		return nil
	}

	// Recheck under the poll's row lock. Leave every offered command alone,
	// even after NotNow. Audit only cancellations this writer actually won.
	at = at.UTC()
	rows, err = tx.Query(ctx, `UPDATE mdm_enrolment_queue SET state='cancelled',updated_at=$1
 WHERE id=ANY($2::uuid[]) AND state='queued' AND attempts=0 AND sent_at IS NULL
 RETURNING id,enrolment_id`, at, denied)
	if err != nil {
		return err
	}
	type cancelled struct{ queueID, enrolment uuid.UUID }
	ids, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (cancelled, error) {
		var c cancelled
		err := row.Scan(&c.queueID, &c.enrolment)
		return c, err
	})
	if err != nil {
		return err
	}
	appender := audit.NewPostgresAppender()
	for _, id := range ids {
		entry, err := audit.NewMDMCommandCancelled(actor, id.enrolment, id.queueID, at)
		if err != nil {
			return err
		}
		if err := appender.Append(ctx, tx, entry); err != nil {
			return err
		}
	}
	return nil
}
