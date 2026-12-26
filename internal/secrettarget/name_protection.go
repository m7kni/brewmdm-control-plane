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

	// Only the device-channel iPhone and iPad Settings operation is
	// delegated. Qualify once, then check coverage per queued enrolment.
	var mobileAssignments []uuid.UUID
	var owner bool
	if subject != uuid.Nil {
		principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, subject, auth.LockShare)
		if err == nil {
			owner = principal.HasPreset(authz.StructuralOwnerPresets())
			mobileAssignments, err = auth.QualifyForList(ctx, tx, auth.Actor{Principal: principal}, auth.OperationFor("settings.rename", authz.MDMRemoteOperations))
		}
		if err != nil && !errors.Is(err, auth.ErrSessionUnavailable) {
			return err
		}
	}

	// A poll locks the same row before claiming it. Leave every offered
	// command alone, even after NotNow. Automatic renders have no receipt.
	// Pair each cancellation with the activating event's actor and instant.
	at = at.UTC()
	rows, err := tx.Query(ctx, `WITH requests AS (
 SELECT r.actor_user_id,convert_from(r.response_json,'UTF8')::jsonb AS receipt
 FROM mdm_settings_command_receipts r WHERE $2::boolean OR r.actor_user_id=$3::uuid
 )
 UPDATE mdm_enrolment_queue q SET state='cancelled',updated_at=$1
 FROM mdm_commands c JOIN requests r ON r.receipt->>'commandUuid'=c.command_uuid
 JOIN mdm_enrolment_validation_target target ON target.enrolment_id=(r.receipt->>'enrolmentId')::uuid
 WHERE c.id=q.command_id AND c.request_type='Settings' AND r.receipt->>'item'='DeviceName'
 AND target.enrolment_id=q.enrolment_id
 AND q.state='queued' AND q.attempts=0 AND q.sent_at IS NULL
 AND (NOT EXISTS (
   SELECT FROM users u JOIN access_assignments a ON a.user_id=u.id
   WHERE u.id=r.actor_user_id AND u.state='active' AND u.removed_at IS NULL)
   OR (NOT EXISTS (SELECT FROM access_assignments a WHERE a.user_id=r.actor_user_id AND NOT a.limited
     AND (a.role='owner' OR (target.operating_system='iOS' AND a.role IN ('admin','operator')))) AND
     CASE WHEN target.operating_system='macOS' THEN $4::boolean ELSE $5::boolean END)
   OR (r.actor_user_id=$3 AND NOT $7::boolean AND (target.operating_system IS DISTINCT FROM 'iOS'
     OR NOT access_enrolment(r.actor_user_id,$6::uuid[],false,NULL,q.enrolment_id))))
 RETURNING q.id,q.enrolment_id`, at, activated, subject, nameRestricted(after.inputs, true), nameRestricted(after.inputs, false), mobileAssignments, owner)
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
