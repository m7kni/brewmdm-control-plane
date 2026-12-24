package schema_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// A refresh can start before erasure and write its transitions afterwards.
// Its first insert must not own a marker that erasure needs while holding
// the reconciliation lock and the revoked device. Otherwise the later
// transition's foreign key waits on the very device waiting for the marker.
func TestPatchErasureCanFinishBetweenRefreshAndTransitions(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	fpApply(ctx, t, h, currentSchemaCached(t))
	owner, device, prior, refresh := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	app := h.ApplicationPool()
	mustExec(ctx, t, app, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner)
	mustExec(ctx, t, app, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at,platform,homebrew_prefix)
 VALUES($1,'Patch erasure','test','revoked',$2,clock_timestamp(),clock_timestamp(),'macos','/opt/homebrew')`, device, owner)
	const insertRefresh = `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at)
 VALUES($1,'osv','available',now(),now(),now())`
	const insertDetection = `INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,severity,first_detection_known)
 VALUES($1,$2,'formula','','curl','example','detected','["1"]',now(),'high',true)`
	mustExec(ctx, t, app, insertRefresh, prior)
	mustExec(ctx, t, app, insertDetection, prior, device)
	writer, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	if _, err = writer.Exec(ctx, insertRefresh, refresh); err != nil {
		t.Fatal(err)
	}
	erase, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = erase.Rollback(ctx) }()
	if _, err = erase.Exec(ctx, `SET LOCAL lock_timeout='500ms'`); err != nil {
		t.Fatal(err)
	}
	if err = store.LockCatalogueAvailabilityReconciliation(ctx, erase); err != nil {
		t.Fatal(err)
	}
	if _, err = erase.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE NOWAIT`, device); err != nil {
		t.Fatal(err)
	}
	if _, err = erase.Exec(ctx, `SELECT erase_revoked_device($1)`, device); err != nil {
		t.Fatalf("erasure waited for unfinished refresh: %v", err)
	}
	if err = erase.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var remains bool
	if err = app.QueryRow(ctx, `SELECT EXISTS(SELECT FROM patch_resolution_evidence WHERE device_id=$1)`, device).Scan(&remains); err != nil || remains {
		t.Fatalf("after erase evidence remains=%v: %v", remains, err)
	}
	_, err = writer.Exec(ctx, insertDetection, refresh, device)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23503" {
		t.Fatalf("expected deleted device foreign key refusal, got %v", err)
	}
}

// Damage to an unrelated device belongs to bounded repair. A normal
// advisory write must never scan and rewrite that device as a side effect.
func TestPatchPublisherLeavesOtherDevicesForRepair(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	fpApply(ctx, t, h, currentSchemaCached(t))
	other, device, owner, refresh := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	app := h.ApplicationPool()
	mustExec(ctx, t, app, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner)
	mustExec(ctx, t, app, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES($1,'Only changed device','test','active',$2,now(),'macos','/opt/homebrew')`, device, owner)
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO patch_resolution_evidence(transition_sequence,device_id,kind,tap_key,token,advisory_id)
 VALUES(1,$1,'formula','','unrelated','absent')`, other)
	mustExec(ctx, t, app, `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at)
 VALUES($1,'osv','available',now(),now(),now())`, refresh)
	mustExec(ctx, t, app, `INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,severity,first_detection_known)
 VALUES($1,$2,'formula','','curl','example','detected','["1"]',now(),'high',true)`, refresh, device)
	var valid bool
	if err := app.QueryRow(ctx, `SELECT count(*)=2 AND bool_or(device_id=$1 AND transition_sequence=0) AND bool_or(device_id=$2 AND transition_sequence=1) FROM patch_resolution_evidence`, device, other).Scan(&valid); err != nil || !valid {
		t.Fatalf("publisher missed target, left a marker or rewrote unrelated evidence: %v", err)
	}
}
