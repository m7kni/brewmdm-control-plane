package secrettarget

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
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
	facts, template, err := readAccessFacts(ctx, tx, nil)
	if err != nil {
		return NameProtection{}, err
	}
	// Start from names alone. A direct asset tag or directory predicate
	// does not by itself turn on a naming dependency.
	names := map[string]bool{"device_name": facts["device_name"], "hostname": facts["hostname"]}
	includeDependencies(names, template)
	return NameProtection{inputs: names}, nil
}

// CloseNewlyProtectedRenames withdraws only manual requests never offered
// to the device. The poll locks the same queue row before claiming it. Once
// a claim wins, the conditional UPDATE leaves it alone, even after NotNow.
// Automatic renders have no manual receipt. Pair each closed cancellation
// audit with its cause using the activating event's actor and exact instant.
func (before NameProtection) CloseNewlyProtectedRenames(ctx context.Context, tx pgx.Tx, actor uuid.UUID, at time.Time) error {
	after, err := ReadNameProtection(ctx, tx)
	if err != nil {
		return err
	}
	for input, active := range after.inputs {
		if active && !before.inputs[input] {
			return cancelPendingRenames(ctx, tx, actor, at.UTC())
		}
	}
	return nil
}

func cancelPendingRenames(ctx context.Context, tx pgx.Tx, actor uuid.UUID, at time.Time) error {
	rows, err := tx.Query(ctx, `WITH requests AS (
 SELECT r.actor_user_id,convert_from(r.response_json,'UTF8')::jsonb AS receipt
 FROM mdm_settings_command_receipts r
 )
 UPDATE mdm_enrolment_queue q SET state='cancelled',updated_at=$1
 FROM mdm_commands c JOIN requests r ON r.receipt->>'commandUuid'=c.command_uuid
 WHERE c.id=q.command_id AND c.request_type='Settings' AND r.receipt->>'item'='DeviceName'
 AND r.receipt->>'enrolmentId'=q.enrolment_id::text
 AND q.state='queued' AND q.attempts=0 AND q.sent_at IS NULL
 AND (device_scope_restricts(r.actor_user_id) OR NOT EXISTS (
   SELECT FROM users u WHERE u.id=r.actor_user_id AND u.state='active' AND u.removed_at IS NULL))
 RETURNING q.id,q.enrolment_id`, at)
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
