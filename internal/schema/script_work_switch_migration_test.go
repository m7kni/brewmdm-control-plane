package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	scriptWorkSwitchStep        = "305"
	scriptWorkSwitchPredecessor = "dff7e9b60472cbbb864a733a3ef145d0a6be28df49685d764e8367aac05d856e"
)

// upgradeToScriptWorkSwitch seeds the schema before step 305, applies the step and
// checks that the upgraded catalogue matches a fresh one.
func upgradeToScriptWorkSwitch(t *testing.T, seed func(*testdb.Harness)) *testdb.Harness {
	t.Helper()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == scriptWorkSwitchStep })
	if index < 1 || current.Steps[index].FromDigest != scriptWorkSwitchPredecessor {
		t.Fatalf("missing script work switch transition %s", scriptWorkSwitchStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	seed(h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	return h
}

// The switch ends every live assignment and open run, whichever user the older
// revision named. The revisions and the runs they made stay readable. A value
// that a script produced goes stale, because no Mac runs that script now. A value
// that the agent reports itself does not.
func TestScriptWorkSwitchMigration(t *testing.T) {
	ctx := t.Context()
	user, device, group := uuid.New(), uuid.New(), uuid.New()
	contexts := []string{"coordinator-root", "signed-in-user", "daemon-non-root"}
	h := upgradeToScriptWorkSwitch(t, func(h *testdb.Harness) {
		conn, err := h.AdminPool().Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		seed := func(statement string, args ...any) {
			t.Helper()
			if _, err := conn.Exec(ctx, statement, args...); err != nil {
				conn.Release()
				t.Fatalf("%s: %v", statement, err)
			}
		}
		// Only the script rows matter here, so the people, Mac and group they name
		// are not seeded.
		seed(`SET session_replication_role = replica`)
		for _, execution := range contexts {
			script := uuid.New()
			seed(`INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,$2,$3,now(),1)`, script, "Written for "+execution, user)
			seed(`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
			VALUES($1,1,'zsh',$2,'true','[]',1000,1024,$3,now())`, script, execution, user)
			seed(`INSERT INTO managed_script_assignments(id,script_id,group_id,frequency,retry_count,assigned_by_user_id,assigned_at,approved_revision) VALUES(gen_random_uuid(),$1,$2,'once',1,$3,now(),1)`, script, group, user)
			seed(`INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at) VALUES(gen_random_uuid(),$1,1,$2,'run-now',$3,now(),now()+interval '1 hour')`, script, device, user)
			seed(`INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_at,expires_at) VALUES(gen_random_uuid(),$1,1,$2,'retry',now(),now()+interval '1 hour')`, script, device)
			seed(`INSERT INTO managed_script_runs(run_id,device_id,effective_revision,delivery_id,script_id,script_revision,trigger,started_at,duration_milliseconds,outcome,exit_code,stdout_text,stdout_truncated,stderr_text,stderr_truncated,request_digest,received_at)
			VALUES(gen_random_uuid(),$1,1,$2,$2,1,'assignment',now(),1,'exited',0,'kept',false,'',false,sha256('fixture'),now())`, device, script)
		}
		for _, source := range []string{"script", "agent"} {
			seed(`INSERT INTO custom_attribute_values(device_id,definition_id,value_type,value,collected_at,accepted_at,source,script_revision,last_attempt_at)
			VALUES($1,gen_random_uuid(),'integer','17',now(),now(),$2,CASE $2 WHEN 'script' THEN 1 END,CASE $2 WHEN 'script' THEN now() END)`, device, source)
		}
		seed(`SET session_replication_role = DEFAULT`)
		conn.Release()
	})
	for _, execution := range contexts {
		var assignments, live, requests, open, runs int
		if err := h.AdminPool().QueryRow(ctx, `SELECT
			(SELECT count(*) FROM managed_script_assignments a WHERE a.script_id=r.script_id),
			(SELECT count(*) FROM managed_script_assignments a WHERE a.script_id=r.script_id AND a.removed_at IS NULL),
			(SELECT count(*) FROM managed_script_run_requests q WHERE q.script_id=r.script_id),
			(SELECT count(*) FROM managed_script_run_requests q WHERE q.script_id=r.script_id AND q.completed_at IS NULL),
			(SELECT count(*) FROM managed_script_runs x WHERE x.script_id=r.script_id AND x.stdout_text='kept')
			FROM managed_script_revisions r WHERE r.execution_context=$1 AND r.body='true'`, execution).Scan(&assignments, &live, &requests, &open, &runs); err != nil {
			t.Fatalf("%s: %v", execution, err)
		}
		if assignments != 1 || live != 0 || requests != 2 || open != 0 || runs != 1 {
			t.Errorf("%s: %d of %d assignments are live, %d of %d runs are open and %d results are kept", execution, live, assignments, open, requests, runs)
		}
	}
	for source, want := range map[string]bool{"script": true, "agent": false} {
		var stale bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT stale FROM custom_attribute_values WHERE source=$1 AND value='17'`, source).Scan(&stale); err != nil {
			t.Fatalf("%s value: %v", source, err)
		}
		if stale != want {
			t.Errorf("the %s value is stale = %v, want %v", source, stale, want)
		}
	}
}

// A step belongs to the run that its request names, and a pre-install pass and its
// package belong to each other for good. Steps from before keep what they had.
func TestScriptWorkSwitchTiesStepsMigration(t *testing.T) {
	const (
		request = `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_at,expires_at)
 VALUES($1,$2,$3,$4,'catalogue',now(),now()+interval '1 hour')`
		step = `INSERT INTO mdm_package_catalogue_script_steps(id,item_id,revision_id,enrolment_id,authentication_generation,device_id,stage,script_id,script_revision,request_id,delivery_id,created_at,closed_at,closed_reason,exit_code)
 VALUES($1,gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),$2,$3,$4,1,$5,$6,now(),now(),'passed',0)`
		moveRun = `UPDATE mdm_package_catalogue_script_steps SET request_id=$2,device_id=$3,script_id=$4,script_revision=$5 WHERE id=$1`
		name    = `UPDATE mdm_package_catalogue_script_steps SET delivery_id=$2 WHERE id=$1`
		tie     = "mdm_package_catalogue_script_steps_request_fkey"
	)
	device, otherDevice, script, otherScript := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	used, unused, post := uuid.New(), uuid.New(), uuid.New()
	usedRequest, unusedRequest := uuid.New(), uuid.New()
	sent, next := uuid.New(), uuid.New()
	h := upgradeToScriptWorkSwitch(t, func(h *testdb.Harness) {
		seed := func(statement string, args ...any) {
			t.Helper()
			if err := alone(t, h, statement, args...); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
		}
		for _, id := range []uuid.UUID{device, otherDevice} {
			seed(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at,platform,homebrew_prefix)
 VALUES($1,'Script fixture','test','revoked',gen_random_uuid(),now(),now(),'macos','/opt/homebrew')`, id)
		}
		for _, id := range []uuid.UUID{script, otherScript} {
			seed(scriptRevisionRow, id, "true", "[]", 1000)
		}
		seed(`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
 VALUES($1,2,'zsh','root','true','[]',1000,1024,gen_random_uuid(),now())`, script)
		for _, id := range []uuid.UUID{sent, next} {
			seed(`INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version)
 VALUES($1,gen_random_uuid(),$1::uuid::text,'https://example.invalid/m','x','https://example.invalid/p',sha256('p'),1,'com.example.tool','1')`, id)
		}
		seed(request, usedRequest, script, 1, device)
		seed(request, unusedRequest, script, 1, device)
		seed(step, used, device, "pre-install", script, usedRequest, sent)
		seed(step, unused, device, "pre-install", script, unusedRequest, nil)
	})
	ctx := t.Context()
	var kept int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_package_catalogue_script_steps WHERE (id=$1 AND request_id=$2 AND delivery_id=$3) OR (id=$4 AND delivery_id IS NULL)`,
		used, usedRequest, sent, unused).Scan(&kept); err != nil || kept != 2 {
		t.Fatalf("the step kept %d of 2 steps: %v", kept, err)
	}
	code := func(what, want, constraint string, pool *pgxpool.Pool, statement string, args ...any) {
		t.Helper()
		_, err := pool.Exec(ctx, statement, args...)
		got := sqlState(t, err)
		named := ""
		if failure, ok := errors.AsType[*pgconn.PgError](err); ok {
			named = failure.ConstraintName
		}
		if got != want || named != constraint {
			t.Errorf("%s: code %q of %q, want %q of %q: %v", what, got, named, want, constraint, err)
		}
	}
	admin, app := h.AdminPool(), h.ApplicationPool()
	another := uuid.New()
	if err := alone(t, h, request, another, otherScript, 1, otherDevice); err != nil {
		t.Fatal(err)
	}
	code("a run on another Mac", "23503", tie, admin, moveRun, unused, unusedRequest, otherDevice, script, 1)
	code("a run of another script", "23503", tie, admin, moveRun, unused, unusedRequest, device, otherScript, 1)
	code("a run of another revision", "23503", tie, admin, moveRun, unused, unusedRequest, device, script, 2)
	code("another request alone", "23503", tie, admin, moveRun, unused, another, device, script, 1)
	code("a whole other run", "", "", admin, moveRun, unused, another, otherDevice, otherScript, 1)

	code("a package on a used pass", "23514", "", app, name, used, next)
	code("a used pass made free", "23514", "", app, name, used, nil)
	code("the same package again", "", "", app, name, used, sent)
	code("a second pass for one package", "23505", "mdm_package_catalogue_script_steps_pass_idx", app, name, unused, sent)
	code("a package on an unused pass", "", "", app, name, unused, next)
	for _, id := range []uuid.UUID{post, uuid.New()} {
		run := uuid.New()
		if err := alone(t, h, request, run, script, 1, device); err != nil {
			t.Fatal(err)
		}
		if err := alone(t, h, step, id, device, "post-install", script, run, sent); err != nil {
			t.Errorf("a post-install step after the same package: %v", err)
		}
	}
	code("a post-install step moved to another package", "23514", "", app, name, post, next)

	var left int
	mustExec(ctx, t, admin, `DELETE FROM managed_script_run_requests WHERE id=$1`, usedRequest)
	mustExec(ctx, t, admin, `DELETE FROM mdm_enterprise_application_deliveries WHERE id=$1`, next)
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM mdm_package_catalogue_script_steps WHERE id=ANY($1)`, []uuid.UUID{used, unused}).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d steps outlived their run or package: %v", left, err)
	}
}

// Only the schedule may change a group's members without a person, and it says so.
func TestScriptWorkSwitchScheduledGroupChangeMigration(t *testing.T) {
	const (
		created, updated = "device-group.created", "device-group.updated"
		scheduled        = `{"schemaVersion":1,"trigger":"schedule","changes":["members"]}`
		byPerson         = `{"schemaVersion":1,"changes":["name","members"]}`
	)
	actor, group := uuid.New(), uuid.New()
	agent := `"agentCredentialId":"` + uuid.NewString() + `"`
	h := upgradeToScriptWorkSwitch(t, func(h *testdb.Harness) {
		mustExec(t.Context(), t, h.MigrationPool(), `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
		mustExec(t.Context(), t, h.ApplicationPool(), auditRow, created, actor, group, `{"schemaVersion":1}`)
		mustExec(t.Context(), t, h.ApplicationPool(), auditRow, updated, actor, group, byPerson)
		_, err := h.ApplicationPool().Exec(t.Context(), auditRow, updated, nil, group, scheduled)
		if got := sqlState(t, err); got != "23514" {
			t.Fatalf("a scheduled change before the step: %q", got)
		}
	})
	var kept int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE subject_id=$1`, group).Scan(&kept); err != nil || kept != 2 {
		t.Fatalf("kept %d of 2 events: %v", kept, err)
	}
	for _, test := range []struct {
		name, event    string
		actor, subject any
		data, want     string
	}{
		{"scheduled change of members", updated, nil, group, scheduled, ""},
		{"scheduled change by a person", updated, actor, group, scheduled, "23514"},
		{"scheduled change of no group", updated, nil, nil, scheduled, "23514"},
		{"scheduled creation", created, nil, group, scheduled, "23514"},
		{"scheduled creation without changes", created, nil, group, `{"schemaVersion":1,"trigger":"schedule"}`, "23514"},
		{"scheduled change of a name", updated, nil, group, `{"schemaVersion":1,"trigger":"schedule","changes":["name"]}`, "23514"},
		{"scheduled change of members and a name", updated, nil, group, `{"schemaVersion":1,"trigger":"schedule","changes":["members","name"]}`, "23514"},
		{"scheduled change of nothing", updated, nil, group, `{"schemaVersion":1,"trigger":"schedule"}`, "23514"},
		{"scheduled change by an agent", updated, nil, group, `{"schemaVersion":1,"trigger":"schedule","changes":["members"],` + agent + `}`, "23514"},
		{"another trigger", updated, nil, group, `{"schemaVersion":1,"trigger":"person","changes":["members"]}`, "23514"},
		{"empty trigger", updated, nil, group, `{"schemaVersion":1,"trigger":null,"changes":["members"]}`, "23514"},
		{"nobody and no trigger", updated, nil, group, `{"schemaVersion":1,"changes":["members"]}`, "23514"},
		{"person", updated, actor, group, byPerson, ""},
		{"agent", updated, actor, group, `{"schemaVersion":1,"changes":["priority"],` + agent + `}`, ""},
		{"creation", created, actor, group, `{"schemaVersion":1}`, ""},
		{"creation by nobody", created, nil, group, `{"schemaVersion":1}`, "23514"},
		{"creation with changes", created, actor, group, byPerson, "23514"},
		{"unknown change", updated, actor, group, `{"schemaVersion":1,"changes":["rule"]}`, "23514"},
		{"no change", updated, actor, group, `{"schemaVersion":1,"changes":[]}`, "23514"},
	} {
		_, err := h.ApplicationPool().Exec(t.Context(), auditRow, test.event, test.actor, test.subject, test.data)
		if got := sqlState(t, err); got != test.want {
			t.Errorf("%s: code %q, want %q: %v", test.name, got, test.want, err)
		}
	}
	var unnamed int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND actor_user_id IS NULL`, group).Scan(&unnamed); err != nil || unnamed != 1 {
		t.Fatalf("%d events without a person, want the scheduled one: %v", unnamed, err)
	}
}
