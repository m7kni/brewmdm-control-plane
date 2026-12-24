package schema_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Erasing a revoked device removes its managed-script rows (#2938, #255),
// including a Run now request that a signed issuance and a run record name.
// Every row hangs off the device, so the device delete must not trip on the
// order its cascades run in.
func TestDeviceErasureRemovesManagedScriptRunNowRows(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, current)
	owner, device, script, request, delivery, run := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seed := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	seed(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner)
	seed(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at,platform,homebrew_prefix)
 VALUES($1,'Script fixture','test','revoked',$2,clock_timestamp(),clock_timestamp(),'macos','/opt/homebrew')`, device, owner)
	seed(`INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,'Fixture script',$2,clock_timestamp(),1)`, script, owner)
	seed(`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
 VALUES($1,1,'zsh','coordinator-root','true','[]',1000,1024,$2,clock_timestamp())`, script, owner)
	seed(`INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at)
 VALUES($1,$2,1,$3,'run-now',$4,clock_timestamp(),clock_timestamp()+interval '1 hour')`, request, script, device, owner)
	seed(`INSERT INTO managed_script_issuance_sets(device_id,effective_revision,entries_digest) VALUES($1,1,sha256('entries'))`, device)
	seed(`INSERT INTO managed_script_issuances(device_id,effective_revision,delivery_id,wire_script_revision,script_id,script_revision,request_id,trigger)
 VALUES($1,1,$2,1,$3,1,$4,'run-now')`, device, delivery, script, request)
	seed(`INSERT INTO managed_script_runs(run_id,device_id,effective_revision,delivery_id,script_id,script_revision,trigger,request_id,started_at,duration_milliseconds,outcome,exit_code,stdout_text,stdout_truncated,stderr_text,stderr_truncated,request_digest,received_at)
 VALUES($1,$2,1,$3,$4,1,'run-now',$5,clock_timestamp(),10,'exited',0,'','false','','false',sha256('request'),clock_timestamp())`, run, device, delivery, script, request)

	if _, err := h.ApplicationPool().Exec(ctx, `SELECT erase_revoked_device($1)`, device); err != nil {
		t.Fatalf("erase a device with a Run now issuance and run: %v", err)
	}
	var left int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM managed_endpoints WHERE id=$1)
 +(SELECT count(*) FROM managed_script_run_requests WHERE device_id=$1)
 +(SELECT count(*) FROM managed_script_issuance_sets WHERE device_id=$1)
 +(SELECT count(*) FROM managed_script_issuances WHERE device_id=$1)
 +(SELECT count(*) FROM managed_script_runs WHERE device_id=$1)`, device).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("erasure left %d device rows", left)
	}
	var revisions int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM managed_script_revisions WHERE script_id=$1`, script).Scan(&revisions); err != nil || revisions != 1 {
		t.Fatalf("erasure changed the script library: revisions=%d %v", revisions, err)
	}
}

// Erasing a revoked device also removes the runs that a catalogue package asked
// it for (#2944), whichever of their parents goes first.
func TestDeviceErasureRemovesPackageScriptSteps(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, current)
	owner, device, script, request, asked := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	conn, err := h.AdminPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seed := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			conn.Release()
			t.Fatalf("%s: %v", sql, err)
		}
	}
	seed(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner)
	seed(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at,platform,homebrew_prefix)
 VALUES($1,'Script fixture','test','revoked',$2,clock_timestamp(),clock_timestamp(),'macos','/opt/homebrew')`, device, owner)
	// The package, its version and the enrolment are not seeded: only the rows that
	// hang off the device matter here.
	seed(`SET session_replication_role = replica`)
	seed(`INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_at,expires_at)
 VALUES($1,$2,1,$3,'catalogue',clock_timestamp(),clock_timestamp()+interval '1 hour')`, request, script, device)
	seed(`INSERT INTO mdm_package_catalogue_mac_requests(id,kind,item_id,revision_id,enrolment_id,authentication_generation,device_id,created_at,checked_at)
 VALUES($1,'uninstall',gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),$2,clock_timestamp(),clock_timestamp())`, asked, device)
	seed(`INSERT INTO mdm_package_catalogue_script_steps(id,item_id,revision_id,enrolment_id,authentication_generation,device_id,stage,script_id,script_revision,request_id,mac_request_id,created_at)
 VALUES(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),$1,'uninstall',$2,1,$3,$4,clock_timestamp())`, device, script, request, asked)
	seed(`SET session_replication_role = DEFAULT`)
	conn.Release()

	if _, err := h.ApplicationPool().Exec(ctx, `SELECT erase_revoked_device($1)`, device); err != nil {
		t.Fatalf("erase a device with a package script step: %v", err)
	}
	var left int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM managed_endpoints WHERE id=$1)
 +(SELECT count(*) FROM managed_script_run_requests WHERE device_id=$1)
 +(SELECT count(*) FROM mdm_package_catalogue_mac_requests WHERE device_id=$1)
 +(SELECT count(*) FROM mdm_package_catalogue_script_steps WHERE device_id=$1)`, device).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("erasure left %d device rows", left)
	}
}
