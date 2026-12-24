package schema_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	packageScriptsStep        = "304"
	packageScriptsPredecessor = "9608002a7fb55d98177441193a25e75d6ad8bcfcbddd407e67eda190f52f650a"
)

// upgradeToPackageScripts seeds the schema before step 304, applies the step and
// checks that the upgraded catalogue matches a fresh one.
func upgradeToPackageScripts(t *testing.T, seed func(*testdb.Harness)) *testdb.Harness {
	t.Helper()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == packageScriptsStep })
	if index < 1 || current.Steps[index].FromDigest != packageScriptsPredecessor {
		t.Fatalf("missing transition %s", packageScriptsStep)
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

// alone writes a row without the people, Mac and package that it names. CHECKs and
// unique indexes still apply.
func alone(t *testing.T, h *testdb.Harness, statement string, args ...any) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), h.AdminPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), statement, args...)
		return err
	})
}

const (
	scriptRevisionRow = `INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
 VALUES($1,1,'zsh','root',$2,$3::jsonb,$4,1024,gen_random_uuid(),now())`
	scriptRequestRow = `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at)
 VALUES($1,$2,1,gen_random_uuid(),$3,$4,now(),now()+interval '1 hour')`
	catalogueItemRow = `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,delivery_route,created_by_user_id,created_at)
 VALUES($1,'Example Tool',$2,'ABCDE12345',$2,'CFBundleShortVersionString',$3,gen_random_uuid(),now())`
	catalogueAttemptRow = `INSERT INTO mdm_package_catalogue_delivery_attempts(id,item_id,revision_id,enrolment_id,authentication_generation,attempt,reason,delivery_id,queued_by_user_id,queued_by_session_id,queued_at)
 VALUES(gen_random_uuid(),$1,gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),1,'install',gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),now())`
	auditRow = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at) VALUES($1,$2,$3,$4::jsonb,clock_timestamp())`
)

// A library script may be longer, take more parameters and run for longer. The step
// ends nothing: a live assignment, an open run and a value that a script produced
// stay as they are for the code that still uses them.
func TestPackageScriptsScriptLimitsMigration(t *testing.T) {
	script, request := uuid.New(), uuid.New()
	long := strings.Repeat("#", 8192)
	parameters := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("{},", n), ",") + "]" }
	h := upgradeToPackageScripts(t, func(h *testdb.Harness) {
		for _, row := range []struct {
			statement string
			args      []any
		}{
			{`INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,'Fixture script',gen_random_uuid(),now(),1)`, []any{script}},
			{scriptRevisionRow, []any{script, long, parameters(16), 300000}},
			{`INSERT INTO managed_script_assignments(id,script_id,group_id,frequency,retry_count,assigned_by_user_id,assigned_at,approved_revision) VALUES(gen_random_uuid(),$1,gen_random_uuid(),'once',1,gen_random_uuid(),now(),1)`, []any{script}},
			{scriptRequestRow, []any{request, script, "run-now", uuid.New()}},
			{`INSERT INTO custom_attribute_values(device_id,definition_id,value_type,value,collected_at,accepted_at,source,script_revision,last_attempt_at)
 VALUES(gen_random_uuid(),gen_random_uuid(),'integer','17',now(),now(),'script',1,now())`, nil},
		} {
			if err := alone(t, h, row.statement, row.args...); err != nil {
				t.Fatalf("%s: %v", row.statement, err)
			}
		}
		for name, args := range map[string][]any{"body": {long + "#", "[]", 1}, "parameters": {"true", parameters(17), 1}, "timeout": {"true", "[]", 300001}} {
			if got := sqlState(t, alone(t, h, scriptRevisionRow, append([]any{uuid.New()}, args...)...)); got != "23514" {
				t.Fatalf("a larger %s before the step: %q", name, got)
			}
		}
	})
	var kept, live, open, current int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM managed_script_revisions WHERE script_id=$1 AND body=$2),
 (SELECT count(*) FROM managed_script_assignments WHERE script_id=$1 AND removed_at IS NULL),
 (SELECT count(*) FROM managed_script_run_requests WHERE id=$3 AND completed_at IS NULL),
 (SELECT count(*) FROM custom_attribute_values WHERE source='script' AND NOT stale)`, script, long, request).Scan(&kept, &live, &open, &current); err != nil {
		t.Fatal(err)
	}
	if kept != 1 || live != 1 || open != 1 || current != 1 {
		t.Fatalf("revisions=%d live assignments=%d open runs=%d current values=%d, want one of each", kept, live, open, current)
	}
	for name, test := range map[string]struct {
		args []any
		want string
	}{
		"largest":               {[]any{strings.Repeat("#", 65536), parameters(32), 3600000}, ""},
		"body too long":         {[]any{strings.Repeat("#", 65537), "[]", 1}, "23514"},
		"empty body":            {[]any{"", "[]", 1}, "23514"},
		"too many parameters":   {[]any{"true", parameters(33), 1}, "23514"},
		"parameters not a list": {[]any{"true", "{}", 1}, "23514"},
		"timeout too long":      {[]any{"true", "[]", 3600001}, "23514"},
	} {
		if got := sqlState(t, alone(t, h, scriptRevisionRow, append([]any{uuid.New()}, test.args...)...)); got != test.want {
			t.Errorf("%s: code %q, want %q", name, got, test.want)
		}
	}
}

// Items, packages, runs and audit facts from before stay as they were, and the code
// before the step can go on writing them.
func TestPackageScriptsKeepsTheCatalogueMigration(t *testing.T) {
	actor, script, item, other := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	id := uuid.NewString()
	session := `"sessionId":"` + id + `"`
	facts := []struct {
		event   string
		subject uuid.UUID
		data    string
	}{
		{"mdm.package-catalogue.delivery-retried", item, `{"schemaVersion":1,"itemId":"` + item.String() + `","revisionId":"` + id + `","deliveryId":"` + id + `","enrolmentId":"` + id + `","assignmentId":"` + id + `",` + session + `}`},
		{"mdm.package-catalogue.delivery-retried", item, `{"schemaVersion":1,"itemId":"` + item.String() + `","revisionId":"` + id + `","deliveryId":"` + id + `","enrolmentId":"` + id + `","agentCredentialId":"` + id + `"}`},
		{"managed-script.revision-created", script, `{"schemaVersion":1,"scriptId":"` + script.String() + `","revision":1,` + session + `}`},
		{"managed-script.assignment-changed", script, `{"schemaVersion":1,"scriptId":"` + script.String() + `","frequency":"once","groupCount":2,` + session + `}`},
		{"managed-script.run-requested", script, `{"schemaVersion":1,"scriptId":"` + script.String() + `","revision":1,"deviceCount":2,"agentCredentialId":"` + id + `","agentUseId":"` + id + `"}`},
	}
	// What the code before the step writes, with nothing about the new columns.
	write := func(when string, h *testdb.Harness, item uuid.UUID) {
		t.Helper()
		for _, row := range []struct {
			statement string
			args      []any
		}{
			{catalogueItemRow, []any{item, "com.example." + when, "command"}},
			{`UPDATE mdm_package_catalogue_items SET delivery_route='declaration' WHERE id=$1`, []any{item}},
			{`UPDATE mdm_package_catalogue_items SET delivery_route='command' WHERE id=$1`, []any{item}},
			{catalogueAttemptRow, []any{item}},
			{scriptRequestRow, []any{uuid.New(), script, "run-now", actor}},
			{scriptRequestRow, []any{uuid.New(), script, "retry", nil}},
		} {
			if err := alone(t, h, row.statement, row.args...); err != nil {
				t.Fatalf("%s the step: %s: %v", when, row.statement, err)
			}
		}
		for _, fact := range facts {
			if _, err := h.ApplicationPool().Exec(t.Context(), auditRow, fact.event, actor, fact.subject, fact.data); err != nil {
				t.Fatalf("%s the step: %s %s: %v", when, fact.event, fact.data, err)
			}
		}
	}
	h := upgradeToPackageScripts(t, func(h *testdb.Harness) {
		mustExec(t.Context(), t, h.MigrationPool(), `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
		write("before", h, item)
	})
	write("after", h, other)
	var items, attempts, requests, stored int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM mdm_package_catalogue_items WHERE num_nonnulls(preinstall_script_id,preinstall_script_revision,postinstall_script_id,postinstall_script_revision,uninstall_script_id,uninstall_script_revision)=0),
 (SELECT count(*) FROM mdm_package_catalogue_delivery_attempts WHERE NOT runs_postinstall),
 (SELECT count(*) FROM managed_script_run_requests WHERE completed_at IS NULL),
 (SELECT count(*) FROM audit_events WHERE subject_id=ANY($1))`, []uuid.UUID{item, script}).Scan(&items, &attempts, &requests, &stored); err != nil {
		t.Fatal(err)
	}
	if items != 2 || attempts != 2 || requests != 4 || stored != 2*len(facts) {
		t.Fatalf("items=%d attempts=%d runs=%d facts=%d, want 2, 2, 4 and %d", items, attempts, requests, stored, 2*len(facts))
	}
}

// An item approves exact script revisions, on the one route that runs them. The
// audit facts name what was approved, retried and asked for.
func TestPackageScriptsApprovalMigration(t *testing.T) {
	actor, script, item := uuid.New(), uuid.New(), uuid.New()
	h := upgradeToPackageScripts(t, func(h *testdb.Harness) {
		mustExec(t.Context(), t, h.MigrationPool(), `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
		if err := alone(t, h, catalogueItemRow, item, "com.example.tool", "command"); err != nil {
			t.Fatal(err)
		}
		if err := alone(t, h, scriptRevisionRow, script, "true", "[]", 1000); err != nil {
			t.Fatal(err)
		}
		if err := alone(t, h, `INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,'Fixture script',gen_random_uuid(),now(),1)`, script); err != nil {
			t.Fatal(err)
		}
	})
	ctx := t.Context()
	code := func(name, want, statement string, args ...any) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(ctx, statement, args...)
		if got := sqlState(t, err); got != want {
			t.Errorf("%s: code %q, want %q: %v", name, got, want, err)
		}
	}
	for _, stage := range []string{"preinstall", "postinstall", "uninstall"} {
		approve := fmt.Sprintf(`UPDATE mdm_package_catalogue_items SET %[1]s_script_id=$2,%[1]s_script_revision=$3 WHERE id=$1`, stage)
		code(stage+" without a revision", "23514", approve, item, script, nil)
		code(stage+" without a script", "23514", approve, item, nil, 1)
		code(stage+" at an unknown revision", "23503", approve, item, script, 2)
		code(stage, "", approve, item, script, 1)
		code(stage+" on another route", "23514", `UPDATE mdm_package_catalogue_items SET delivery_route='patcher' WHERE id=$1`, item)
		code(stage+" detached", "", approve, item, nil, nil)
	}

	id := uuid.NewString()
	session := `"sessionId":"` + id + `"`
	scripts := func(fields string) string {
		return `{"schemaVersion":1,"itemId":"` + item.String() + `",` + fields + session + `}`
	}
	const changed = "mdm.package-catalogue.scripts-changed"
	none := `"preinstallScriptId":null,"preinstallScriptRevision":null,"uninstallScriptId":null,"uninstallScriptRevision":null,`
	code("approved revision", "", auditRow, changed, actor, item, scripts(none+`"postinstallScriptId":"`+id+`","postinstallScriptRevision":3,`))
	code("script without its revision", "23514", auditRow, changed, actor, item, scripts(none+`"postinstallScriptId":"`+id+`","postinstallScriptRevision":null,`))
	code("revision zero", "23514", auditRow, changed, actor, item, scripts(none+`"postinstallScriptId":"`+id+`","postinstallScriptRevision":0,`))
	code("no revisions", "23514", auditRow, changed, actor, item, scripts(`"preinstallScriptId":null,"postinstallScriptId":"`+id+`","uninstallScriptId":null,`))
	code("no person", "23514", auditRow, changed, nil, item, scripts(none+`"postinstallScriptId":null,"postinstallScriptRevision":null,`))

	const retried = "mdm.package-catalogue.delivery-retried"
	retry := `"revisionId":"` + id + `","enrolmentId":"` + id + `",`
	code("retried script step", "", auditRow, retried, actor, item, scripts(retry+`"scriptStepId":"`+id+`",`))
	code("retried delivery and step", "23514", auditRow, retried, actor, item, scripts(retry+`"scriptStepId":"`+id+`","deliveryId":"`+id+`",`))
	code("retried nothing", "23514", auditRow, retried, actor, item, scripts(retry))
	code("retried a step without an id", "23514", auditRow, retried, actor, item, scripts(retry+`"scriptStepId":null,`))

	run := func(fields string) string {
		return `{"schemaVersion":1,"scriptId":"` + script.String() + `","revision":1,` + fields + session + `}`
	}
	both := `"itemId":"` + id + `","enrolmentId":"` + id + `",`
	code("run for an item on a Mac", "", auditRow, "managed-script.run-requested", actor, script, run(both))
	code("run for an item on no Mac", "23514", auditRow, "managed-script.run-requested", actor, script, run(`"itemId":"`+id+`",`))
	code("run with a malformed item", "23514", auditRow, "managed-script.run-requested", actor, script, run(`"itemId":null,"enrolmentId":"`+id+`",`))
	code("another script fact with an item", "23514", auditRow, "managed-script.revision-created", actor, script, run(both))
}

// A step belongs to an assignment or to a person's request, and only a request may
// uninstall. The server can add both and end them, and can delete neither.
func TestPackageScriptsStepsMigration(t *testing.T) {
	h := upgradeToPackageScripts(t, func(*testdb.Harness) {})
	const (
		request = `INSERT INTO mdm_package_catalogue_mac_requests(id,kind,item_id,revision_id,enrolment_id,authentication_generation,device_id,self_service_request_id,runs_postinstall,created_at,checked_at,closed_at,closed_reason)
 VALUES(gen_random_uuid(),$1,$2,gen_random_uuid(),$3,gen_random_uuid(),gen_random_uuid(),$4,$5,now(),now(),CASE WHEN $6::text IS NOT NULL THEN now() END,$6)`
		step = `INSERT INTO mdm_package_catalogue_script_steps(id,item_id,revision_id,enrolment_id,authentication_generation,device_id,stage,script_id,script_revision,request_id,delivery_id,mac_request_id,created_at,closed_at,closed_reason,exit_code)
 VALUES(gen_random_uuid(),$1,gen_random_uuid(),$2,gen_random_uuid(),gen_random_uuid(),$3,gen_random_uuid(),1,gen_random_uuid(),$4,$5,now(),CASE WHEN $6::text IS NOT NULL THEN now() END,$6,$7)`
	)
	code := func(name, want, statement string, args ...any) {
		t.Helper()
		if got := sqlState(t, alone(t, h, statement, args...)); got != want {
			t.Errorf("%s: code %q, want %q", name, got, want)
		}
	}
	item, mac := uuid.New(), uuid.New()
	code("install", "", request, "install", item, mac, uuid.New(), true, nil)
	code("second open request", "23505", request, "uninstall", item, mac, nil, false, nil)
	code("uninstall", "", request, "uninstall", uuid.New(), mac, nil, false, nil)
	code("ended uninstall", "", request, "uninstall", item, mac, nil, false, "still-installed")
	code("uninstall from self-service", "23514", request, "uninstall", uuid.New(), mac, uuid.New(), false, nil)
	code("uninstall with a post-install script", "23514", request, "uninstall", uuid.New(), mac, nil, true, nil)
	code("unknown kind", "23514", request, "other", uuid.New(), mac, nil, false, nil)
	code("unknown end", "23514", request, "install", uuid.New(), mac, nil, false, "other")

	code("step of an assignment", "", step, item, mac, "pre-install", nil, nil, nil, nil)
	code("second open step", "23505", step, item, mac, "pre-install", nil, nil, nil, nil)
	code("post-install step", "", step, uuid.New(), mac, "post-install", uuid.New(), nil, "failed", 1)
	code("post-install step without its package", "23514", step, uuid.New(), mac, "post-install", nil, nil, nil, nil)
	code("pre-install pass that let a package go", "", step, uuid.New(), mac, "pre-install", uuid.New(), nil, "passed", 0)
	code("open pre-install step with a package", "23514", step, uuid.New(), mac, "pre-install", uuid.New(), nil, nil, nil)
	code("pass with a failed exit code", "23514", step, uuid.New(), mac, "pre-install", nil, nil, "passed", 1)
	code("uninstall step", "", step, uuid.New(), mac, "uninstall", nil, uuid.New(), nil, nil)
	code("uninstall step of an assignment", "23514", step, uuid.New(), mac, "uninstall", nil, nil, nil, nil)
	code("unknown stage", "23514", step, uuid.New(), mac, "other", nil, nil, nil, nil)

	app := func(name, want, statement string) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(t.Context(), statement)
		if got := sqlState(t, err); got != want {
			t.Errorf("%s: code %q, want %q", name, got, want)
		}
	}
	app("end the requests", "", `UPDATE mdm_package_catalogue_mac_requests SET closed_at=now(),closed_reason='done',checked_at=now(),runs_postinstall=false WHERE closed_at IS NULL`)
	app("end the steps", "", `UPDATE mdm_package_catalogue_script_steps SET closed_at=now(),closed_reason='superseded',retry_reset=true WHERE closed_at IS NULL`)
	app("change what a request asked for", "42501", `UPDATE mdm_package_catalogue_mac_requests SET kind='install'`)
	app("change what a step runs", "42501", `UPDATE mdm_package_catalogue_script_steps SET script_revision=2`)
	app("delete a request", "42501", `DELETE FROM mdm_package_catalogue_mac_requests`)
	app("delete a step", "42501", `DELETE FROM mdm_package_catalogue_script_steps`)
}
