package pkgcatalogue

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cataloguewake"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// The signer asks here, each time it signs, which package scripts a Mac may run. The
// answer is the sweep's own: both evaluate the item on the Mac by the same rule.

// ErrScriptStepsUnavailable means the steps could not be read. Nothing is signed then.
var ErrScriptStepsUnavailable = errors.New("package script steps are unavailable")

// ErrScriptStepsLocked means someone holds a step, its item, its script or the credential
// of the agent that asked right now.
var ErrScriptStepsLocked = errors.New("package script steps are locked")

// ScriptWork is one package script that a Mac may run now, with the package facts
// among its parameters.
type ScriptWork struct {
	managedscript.Work
	Stage string
}

type pendingScript struct {
	work                    ScriptWork
	item, enrolment, device uuid.UUID
	asked                   pgtype.UUID   // the ask behind the step, if any
	agentUse                uuid.NullUUID // the agent's use behind that ask, if any
}

// PendingScripts locks the open steps of this Mac, their items, their scripts
// and the credentials of the agents that asked through delivery. A step counts only while the item still approves that exact
// script revision, the script has no newer one, and the sweep would let the step go on.
// It does not wait for a lock. An error leaves the caller's transaction failed.
func PendingScripts(ctx context.Context, tx pgx.Tx, device uuid.UUID) ([]ScriptWork, error) {
	rows, err := tx.Query(ctx, `SELECT st.item_id,st.enrolment_id,st.device_id,st.mac_request_id,ask.agent_use_id,st.stage,
 q.id,s.id,r.revision,r.execution_context,r.interpreter,r.body,r.parameters,r.timeout_milliseconds,r.output_bytes_per_stream,q.expires_at,
 i.display_name,v.target_version,i.target_bundle_identifier
 FROM mdm_package_catalogue_script_steps st
 JOIN managed_script_run_requests q ON q.id=st.request_id AND q.completed_at IS NULL AND q.expires_at>clock_timestamp()
 JOIN mdm_package_catalogue_items i ON i.id=st.item_id AND i.retired_at IS NULL
 JOIN mdm_package_catalogue_revisions v ON v.item_id=st.item_id AND v.id=st.revision_id AND v.approved_at IS NOT NULL AND v.retired_at IS NULL
 JOIN managed_scripts s ON s.id=st.script_id AND s.archived_at IS NULL AND s.latest_revision=st.script_revision
 JOIN managed_script_revisions r ON r.script_id=st.script_id AND r.revision=st.script_revision
 LEFT JOIN mdm_package_catalogue_mac_requests ask ON ask.id=st.mac_request_id
 WHERE st.device_id=$1 AND st.closed_at IS NULL AND r.execution_context='root'
 AND CASE st.stage WHEN 'pre-install' THEN i.preinstall_script_id=st.script_id AND i.preinstall_script_revision=st.script_revision
   WHEN 'post-install' THEN i.postinstall_script_id=st.script_id AND i.postinstall_script_revision=st.script_revision
   ELSE i.uninstall_script_id=st.script_id AND i.uninstall_script_revision=st.script_revision END
 ORDER BY st.created_at,st.id FOR SHARE OF st,i,s NOWAIT`, device)
	if err != nil {
		return nil, ErrScriptStepsUnavailable
	}
	open, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (pendingScript, error) {
		var out pendingScript
		var parameters []byte
		var name, version, identifier string
		w := &out.work
		if err := row.Scan(&out.item, &out.enrolment, &out.device, &out.asked, &out.agentUse, &w.Stage, &w.EntryID, &w.ScriptID, &w.Revision, &w.RunAs, &w.Interpreter,
			&w.Body, &parameters, &w.TimeoutMilliseconds, &w.OutputBytesPerStream, &w.Expires, &name, &version, &identifier); err != nil {
			return pendingScript{}, err
		}
		own, err := managedscript.ParseParameters(parameters)
		if err != nil {
			return pendingScript{}, err
		}
		w.Trigger = protocol.ScriptWorkV1TriggerPackage
		own = append(own,
			managedscript.Parameter{Name: protocol.ScriptWorkV1PackageParameterBrewmdmPackageName, Value: name},
			managedscript.Parameter{Name: protocol.ScriptWorkV1PackageParameterBrewmdmPackageVersion, Value: version},
			managedscript.Parameter{Name: protocol.ScriptWorkV1PackageParameterBrewmdmPackageIdentifier, Value: identifier},
			managedscript.Parameter{Name: protocol.ScriptWorkV1PackageParameterBrewmdmPackageStage, Value: w.Stage})
		w.Parameters = own
		return out, nil
	})
	if err == nil {
		err = holdCredentials(ctx, tx, open)
	}
	var refused *pgconn.PgError
	if errors.As(err, &refused) && refused.Code == "55P03" {
		return nil, ErrScriptStepsLocked
	}
	if err != nil {
		return nil, ErrScriptStepsUnavailable
	}
	work := make([]ScriptWork, 0, len(open))
	for _, step := range open {
		stands, err := stepStands(ctx, tx, step)
		if err != nil {
			return nil, ErrScriptStepsUnavailable
		}
		if stands {
			work = append(work, step.work)
		}
	}
	return work, nil
}

// Hold every agent credential through signing, including post-install work.
func holdCredentials(ctx context.Context, tx pgx.Tx, open []pendingScript) error {
	var uses []uuid.UUID
	for _, step := range open {
		if step.agentUse.Valid {
			uses = append(uses, step.agentUse.UUID)
		}
	}
	return auth.HoldAgentUses(ctx, tx, uses)
}

// stepStands evaluates the item on the Mac as the sweep does. It starts nothing, so it
// needs no signing keys.
func stepStands(ctx context.Context, tx pgx.Tx, step pendingScript) (bool, error) {
	if step.asked.Valid {
		return askStands(ctx, tx, step)
	}
	limits, err := LimitsV1()
	if err != nil {
		return false, err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return false, err
	}
	item, err := loadCatalogueItem(ctx, tx, step.item, false)
	if err != nil || item.route != RouteCommand {
		return false, err
	}
	assignments, err := standingAssignments(ctx, tx, step.item, step.enrolment)
	if err != nil || len(assignments) == 0 {
		return false, err
	}
	evaluated, err := (&Service{}).evaluateAssignments(ctx, tx, item, step.enrolment, assignments, now, limits, true)
	if errors.Is(err, appinstall.ErrStandingCatalogueBudget) {
		return false, nil // The sweep cannot decide this step either.
	}
	return err == nil && evaluated.scripts.stands, err
}

// askStands applies the sweep's rule for an ask. Only a pre-install script runs before
// the package went.
func askStands(ctx context.Context, tx pgx.Tx, step pendingScript) (bool, error) {
	item, err := loadCatalogueItem(ctx, tx, step.item, false)
	if err != nil {
		return false, err
	}
	rows, err := tx.Query(ctx, macRequestSelect+` WHERE r.id=$1 AND r.closed_at IS NULL`, step.asked)
	if err != nil {
		return false, err
	}
	ask, err := pgx.CollectExactlyOneRow(rows, scanMacRequest)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || ask.device != step.device {
		return false, err
	}
	var sent *appinstall.DeliveryStatus
	if step.work.Stage == StagePostInstall {
		statuses, err := appinstall.ReadDeliveryStatusesTx(ctx, tx, []uuid.UUID{ask.id})
		if err != nil {
			return false, err
		}
		if status, ok := statuses[ask.id]; ok {
			sent = &status
		}
	}
	// Both fresh and stored documents use these candidates. Bound the signed
	// entry by the stage window as well as its own script request expiry.
	expires := ask.scriptDeadline(step.work.Stage, sent)
	if expires.IsZero() || step.work.Expires == nil {
		return false, nil
	}
	if expires.Before(*step.work.Expires) {
		*step.work.Expires = expires
	}
	return ask.stepAllowed(ctx, tx, item, step.work.Stage != StagePreInstall, *step.work.Expires)
}

// ScriptAnswered closes the request that a recorded run answered and wakes the catalogue,
// which decides what the answer allows. The caller has stored the run.
func ScriptAnswered(ctx context.Context, tx pgx.Tx, request uuid.UUID, now time.Time) error {
	if err := managedscript.CloseCatalogueRequest(ctx, tx, request, now, "answered"); err != nil {
		return ErrScriptStepsUnavailable
	}
	if err := cataloguewake.Signal(ctx, tx); err != nil {
		return ErrScriptStepsUnavailable
	}
	return nil
}
