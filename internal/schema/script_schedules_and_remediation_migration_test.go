package schema_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestScriptSchedulesAndRemediationMigration(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "324")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)

	actor, device, other, script, policy, approval := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seedMigrationOwner(t, h, actor)
	// Isolate unrelated endpoint and credential history on the predecessor only.
	for _, id := range []uuid.UUID{device, other} {
		if err := alone(t, h, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			VALUES($1,$1::uuid::text,'test','active',$2,now(),'macos','/opt/homebrew')`, id, actor); err != nil {
			t.Fatal(err)
		}
	}
	use, group := uuid.New(), uuid.New()
	if err := alone(t, h, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
		VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/example',now())`, use, actor, uuid.New()); err != nil {
		t.Fatal(err)
	}
	mustExec(ctx, t, h.MigrationPool(), `WITH seeded AS (
		INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Test',1,$2,now(),now()) RETURNING id,name
		) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,name,sha256('fixture members'),$2,now() FROM seeded`, group, actor)
	app := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		mustExec(ctx, t, app, query, args...)
	}
	exec(`INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,'Repair',$2,now(),1)`, script, actor)
	exec(`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
		VALUES($1,1,'zsh','signed-in-user','true','[]',1000,1024,$2,now())`, script, actor)
	exec(`INSERT INTO managed_script_assignments(id,script_id,group_id,frequency,assigned_by_user_id,assigned_at,approved_revision)
		VALUES($1,$2,$3,'on-demand',$4,now(),1)`, approval, script, group, actor)
	exec(`INSERT INTO compliance_check_policies(id,name,platform,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Check','macos',1,$2,now(),now())`, policy, actor)
	exec(`INSERT INTO compliance_check_policy_revisions(policy_id,revision,name,rule_ids,group_ids,platform_policy_version,retired,changed_by_user_id,changed_at)
		VALUES($1,1,'Check','{firewall}','{}',2,false,$2,now())`, policy, actor)
	legacy := uuid.New()
	exec(`INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at)
		VALUES($1,$2,1,$3,'run-now',$4,now(),now()+interval '1 hour')`, legacy, script, device, actor)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	requireAccessResult(t, app, `SELECT requested_by_user_id=$2 AND completed_at IS NULL AND starts_at IS NULL AND episode_id IS NULL
		AND NOT EXISTS (SELECT FROM posture_script_actions) FROM managed_script_run_requests WHERE id=$1`, legacy, actor)
	refuse := func(code, query string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, query, args...)
		wantCode(t, query, err, code)
	}
	const schedule = `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,starts_at,expires_at)
		VALUES($1,$2,1,$3,'run-now',$4,now(),now()+$5::int*interval '1 hour',now()+interval '2 hours')`
	scheduled := uuid.New()
	refuse("23514", schedule, scheduled, script, device, actor, 0)
	refuse("23514", schedule, scheduled, script, device, actor, 2)
	exec(schedule, scheduled, script, device, actor, 1)
	refuse("42501", `UPDATE managed_script_run_requests SET starts_at=NULL WHERE id=$1`, scheduled)
	const cancel = `UPDATE managed_script_run_requests SET completed_at=now(),closed_reason='cancelled' WHERE id=$1`
	refuse("23514", cancel, legacy)
	exec(cancel, scheduled)
	requireAccessResult(t, app, `SELECT closed_reason='cancelled' AND completed_at < starts_at AND expires_at-starts_at=interval '1 hour'
		FROM managed_script_run_requests WHERE id=$1`, scheduled)

	const bind = `INSERT INTO posture_script_actions(policy_id,revision,script_id,script_revision,approval_assignment_id,retry_cap,agent_use_id) VALUES($1,1,$2,$3,$4,1,$5)`
	refuse("23503", bind, policy, script, 2, approval, use)
	exec(bind, policy, script, 1, approval, use)
	refuse("23505", bind, policy, script, 1, approval, use)
	refuse("42501", `UPDATE posture_script_actions SET retry_cap=2`)
	const attempt = `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at,
		remediation_policy_id,remediation_revision,episode_id,attempt,agent_use_id)
		VALUES($1,$2,1,$3,'run-now',$4,now(),now()+interval '1 hour',$5,1,$6,$7,$8)`
	first, retry, next := uuid.New(), uuid.New(), uuid.New()
	refuse("23514", attempt, first, script, device, uuid.New(), policy, first, 0, use)
	refuse("23514", attempt, first, script, device, actor, policy, first, 0, nil)
	exec(attempt, first, script, device, actor, policy, first, 0, use)
	refuse("23514", attempt, retry, script, device, actor, policy, first, 1, use)
	const answer = `UPDATE managed_script_run_requests SET completed_at=now(),closed_reason='answered' WHERE id=$1`
	exec(answer, first)
	refuse("23514", attempt, retry, script, other, actor, policy, first, 1, use)
	exec(attempt, retry, script, device, actor, policy, first, 1, use)
	refuse("23505", attempt, uuid.New(), script, device, actor, policy, first, 1, use)
	exec(answer, retry)
	refuse("23514", attempt, uuid.New(), script, device, actor, policy, first, 2, use)
	refuse("23505", attempt, next, script, device, actor, policy, next, 0, use)
	exec(`UPDATE managed_script_run_requests SET episode_ended_at=now() WHERE id=$1`, first)
	refuse("23514", `UPDATE managed_script_run_requests SET episode_ended_at=NULL WHERE id=$1`, first)
	exec(attempt, next, script, device, actor, policy, next, 0, use)
	requireAccessResult(t, app, `SELECT episode_id=$2 AND attempt=1 AND closed_reason='answered' FROM managed_script_run_requests WHERE id=$1`, retry, first)
	exec(`UPDATE managed_script_assignments SET removed_at=now() WHERE id=$1`, approval)
	exec(answer, next)
	refuse("23514", attempt, uuid.New(), script, device, actor, policy, next, 1, use)
}
