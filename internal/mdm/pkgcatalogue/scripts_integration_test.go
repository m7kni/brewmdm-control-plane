package pkgcatalogue_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/scriptwork"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// fixtureSigner stands in for the policy key. The signature only has the right
// shape: script work's own tests check real signing.
type fixtureSigner struct{}

func (fixtureSigner) ScriptWorkKey(ctx context.Context, tx pgx.Tx, device uuid.UUID) (int64, string, error) {
	return policy.ScriptWorkKey(ctx, tx, nil, device)
}

func (fixtureSigner) SignScriptWork(context.Context, pgx.Tx, int64, uuid.UUID, []byte) (string, error) {
	signature := make([]byte, 64)
	signature[31], signature[63] = 1, 1
	return base64.RawURLEncoding.EncodeToString(signature), nil
}

// packageScripts is a catalogue behind its real console routes, one Mac on it and
// that Mac's own script work.
type packageScripts struct {
	deliveryFixture
	call      func(method, path, body string, want int, out any)
	work      *scriptwork.Service
	enrolment uuid.UUID
	token     endpoint.SessionTokenDigest
}

func newPackageScripts(t *testing.T) packageScripts {
	t.Helper()
	f, _ := newHostedFixture(t)
	mac := f.mac(t, 8191)
	token, _ := f.silentMac(t, mac)
	router, _ := f.cataloguePolicyRouter(t, mac)
	f.exec(t, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
 SELECT 1,instance_id,decode('04'||repeat('01',64),'hex'),decode(repeat('02',32),'hex'),1,decode(repeat('03',12),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',16),'hex'),'active',clock_timestamp() FROM brewmdm_instance_identity ON CONFLICT DO NOTHING`)
	f.exec(t, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES(gen_random_uuid(),1,$1,clock_timestamp(),1,'x',decode(repeat('06',32),'hex'))`, f.owner.UserID)
	f.exec(t, `UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)
	return packageScripts{deliveryFixture: f, call: f.catalogueCall(t, router, f.owner.ID), work: scriptwork.NewService(f.h.ApplicationPool(), fixtureSigner{}), enrolment: mac, token: token}
}

// script writes one library script with its first revision.
func (f packageScripts) script(t *testing.T, name, runAs string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	f.revise(t, id, name, runAs, 1)
	return id
}

func (f packageScripts) revise(t *testing.T, id uuid.UUID, name, runAs string, revision int) {
	t.Helper()
	tx, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if revision == 1 {
		if _, err := tx.Exec(f.ctx, `INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,$2,$3,now(),1)`, id, name, f.owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
 VALUES($1,$2,'zsh',$3,'echo fixture','[{"name":"PARAM_MODE","value":"quiet"},{"name":"PARAM_MAC","value":"","source":"device_name"}]',10000,4096,$4,now())`, id, revision, runAs, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE managed_scripts SET latest_revision=$2 WHERE id=$1`, id, revision); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

type scriptChoice struct {
	ScriptID uuid.UUID `json:"scriptId"`
	Revision int       `json:"revision"`
}

func scriptsBody(t *testing.T, pre, post *scriptChoice) string {
	t.Helper()
	raw, err := json.Marshal(map[string]*scriptChoice{"preInstall": pre, "postInstall": post, "uninstall": nil})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// attach approves the first revision of each script through the console route.
func (f packageScripts) attach(t *testing.T, pre, post *scriptChoice) pkgcatalogue.ItemScripts {
	t.Helper()
	var out pkgcatalogue.ItemScripts
	f.call(http.MethodPost, "/scripts", scriptsBody(t, pre, post), http.StatusOK, &out)
	return out
}

// reconcile runs the console's reconcile and returns this Mac's row.
func (f packageScripts) reconcile(t *testing.T) pkgcatalogue.TargetStatus {
	t.Helper()
	var out pkgcatalogue.ReconcileResult
	f.call(http.MethodPost, "/reconciliation", "{}", http.StatusOK, &out)
	if len(out.Failures) != 0 {
		t.Fatalf("reconcile failed: %+v", out.Failures)
	}
	return f.status(t)
}

func (f packageScripts) status(t *testing.T) pkgcatalogue.TargetStatus {
	t.Helper()
	var out pkgcatalogue.AssignmentStatus
	f.call(http.MethodGet, "/assignment-status", "", http.StatusOK, &out)
	index := slices.IndexFunc(out.Targets, func(row pkgcatalogue.TargetStatus) bool { return row.EnrolmentID == f.enrolment.String() })
	if index < 0 {
		t.Fatalf("status has no row for the Mac: %+v", out)
	}
	return out.Targets[index]
}

func (f packageScripts) expect(t *testing.T, state string, deliveries int) pkgcatalogue.TargetStatus {
	t.Helper()
	got := f.reconcile(t)
	if n := f.deliveries(t, f.enrolment); got.State != state || n != deliveries {
		t.Fatalf("state = %s with %d packages sent; want %s with %d. Scripts: %+v", got.State, n, state, deliveries, got.Scripts)
	}
	return got
}

func step(t *testing.T, status pkgcatalogue.TargetStatus, stage string) pkgcatalogue.ScriptStep {
	t.Helper()
	index := slices.IndexFunc(status.Scripts, func(step pkgcatalogue.ScriptStep) bool { return step.Stage == stage })
	if index < 0 {
		t.Fatalf("no %s step in %+v", stage, status.Scripts)
	}
	return status.Scripts[index]
}

// observe has the Mac answer an inventory query from now.
func (f packageScripts) observe(t *testing.T, entries ...map[string]any) {
	t.Helper()
	if f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList' AND q.state IN ('queued','in_flight')`, f.enrolment) == 0 {
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, f.enrolment.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
	}
	f.answerInventory(t, f.enrolment, apps(entries...))
}

// reportRunner has the Mac's agent say that it can run scripts and holds the
// server's active key.
func (f packageScripts) reportRunner(t *testing.T) {
	t.Helper()
	var epoch int64
	var fingerprint []byte
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT epoch,public_key_fingerprint FROM policy_signing_roots WHERE state='active'`).Scan(&epoch, &fingerprint); err != nil {
		t.Fatal(err)
	}
	f.reportStatus(t, fmt.Sprintf(`"trustState":"ready","keyEpoch":%d,"keyFingerprint":%q,"pinned":false`, epoch, base64.RawURLEncoding.EncodeToString(fingerprint)))
}

func (f packageScripts) reportStatus(t *testing.T, trust string) {
	t.Helper()
	if err := f.work.SetStatus(f.ctx, f.token, []byte(`{"schemaVersion":1,"runnerVersion":"0.9.0",`+trust+`,"issuedAtFloor":0,"waiting":[],"droppedResults":0}`)); err != nil {
		t.Fatal(err)
	}
}

// collect fetches the Mac's signed work, a minute after the last time.
func (f packageScripts) collect(t *testing.T) protocol.ScriptWorkPayloadV1 {
	t.Helper()
	f.exec(t, `UPDATE script_work_documents SET signed_at=signed_at-interval '1 minute' WHERE superseded_at IS NULL`)
	return f.collectCurrent(t)
}

func (f packageScripts) collectCurrent(t *testing.T) protocol.ScriptWorkPayloadV1 {
	t.Helper()
	document, err := f.work.Work(f.ctx, f.token, nil)
	if err != nil {
		t.Fatal(err)
	}
	if document == nil {
		return protocol.ScriptWorkPayloadV1{}
	}
	var envelope struct{ Payload string }
	if err := json.Unmarshal(document.Envelope, &envelope); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := protocol.DecodeScriptWorkPayloadV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// entry is the one package script the Mac was given.
func (f packageScripts) entry(t *testing.T, stage string) (protocol.ScriptWorkPayloadV1, protocol.ScriptWorkEntryV1) {
	t.Helper()
	payload := f.collect(t)
	if len(payload.Entries) != 1 || payload.Entries[0].Package == nil || payload.Entries[0].Package.Stage != stage {
		t.Fatalf("the Mac's work = %+v, want one %s script", payload.Entries, stage)
	}
	return payload, payload.Entries[0]
}

func (f packageScripts) report(t *testing.T, payload protocol.ScriptWorkPayloadV1, entry protocol.ScriptWorkEntryV1, exit uint64) {
	t.Helper()
	at := payload.IssuedAt
	raw, err := json.Marshal(protocol.ScriptWorkRunV1{SchemaVersion: 1, RunID: uuid.NewString(), InstanceID: payload.InstanceID, DeviceKeySHA256: payload.DeviceKeySHA256, IssuedAt: payload.IssuedAt,
		EntryID: entry.EntryID, ScriptID: entry.ScriptID, Revision: entry.Revision, Purpose: entry.Purpose, Trigger: entry.Trigger, RunAs: entry.RunAs,
		StartedAt: &at, FinishedAt: &at, Outcome: protocol.ScriptWorkV1OutcomeExited, ExitCode: &exit, Stdout: "fixture output", Stderr: "fixture error"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.work.Record(f.ctx, f.token, raw); err != nil {
		t.Fatal(err)
	}
}

func (f packageScripts) run(t *testing.T, stage string, exit uint64) {
	t.Helper()
	payload, entry := f.entry(t, stage)
	f.report(t, payload, entry, exit)
}

// lapse moves every open request three days back, past any answer.
func (f packageScripts) lapse(t *testing.T) {
	t.Helper()
	f.exec(t, `UPDATE managed_script_run_requests SET requested_at=requested_at-interval '3 days',expires_at=expires_at-interval '3 days' WHERE completed_at IS NULL`)
}

func (f packageScripts) steps(t *testing.T, stage string) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM mdm_package_catalogue_script_steps WHERE stage=$1`, stage)
}

// ready assigns the item to a Mac that can run scripts and lacks the app.
func (f packageScripts) ready(t *testing.T) {
	t.Helper()
	f.reportRunner(t)
	assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.observe(t)
}

// Attaching a script approves one exact revision, so it needs the right to approve
// packages and the right to manage scripts. The delivery routes that would skip the
// script are closed.
func TestPackageScriptsAreApprovedByExactRevision(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	router, _ := f.cataloguePolicyRouter(t, f.enrolment)
	pre, post := f.script(t, "Quit the app", "root"), f.script(t, "Write the licence", "root")
	both := scriptsBody(t, &scriptChoice{pre, 1}, &scriptChoice{post, 1})
	for _, role := range []string{"operator", "auditor"} {
		f.catalogueCall(t, router, session(f.ctx, t, f.h, role).ID)(http.MethodPost, "/scripts", both, http.StatusForbidden, nil)
	}
	customRoleSession := func(name string, scoped bool, caps ...authz.Capability) auth.Session {
		t.Helper()
		roleID, userID, sid := uuid.New(), uuid.New(), uuid.New()
		token := sha256.Sum256([]byte("token:" + sid.String()))
		csrf := sha256.Sum256([]byte("csrf:" + sid.String()))
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, roleID, name+"-"+roleID.String()[:8], f.owner.UserID); err != nil {
			t.Fatal(err)
		}
		for _, cap := range caps {
			if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, string(cap)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.h.MigrationPool().Exec(f.ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited,custom_role_id) SELECT id,$2,false,$3 FROM person`, userID, string(authz.Custom), roleID); err != nil {
			t.Fatal(err)
		}
		if scoped {
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, userID, f.owner.UserID); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, sid, userID, token[:], csrf[:]); err != nil {
			t.Fatal(err)
		}
		testdb.SignIn(f.ctx, t, f.h.MigrationPool(), sid)
		return auth.Session{ID: sid.String(), UserID: userID.String(), Scope: authz.GeneralSession}
	}
	// Issue #84 AC2: attaching package scripts requires both software.manage and
	// scripts.manage at fleet-wide scope. Holding either capability alone, or
	// holding both under a device-group limit, is refused.
	for _, tc := range []struct {
		name   string
		scoped bool
		caps   []authz.Capability
	}{
		{"software manager alone", false, []authz.Capability{authz.FleetRead, authz.SoftwareManage}},
		{"script manager alone", false, []authz.Capability{authz.FleetRead, authz.ScriptsRun, authz.ScriptsManage}},
		{"scoped software and script manager", true, []authz.Capability{authz.FleetRead, authz.SoftwareManage, authz.ScriptsRun, authz.ScriptsManage}},
	} {
		f.catalogueCall(t, router, customRoleSession(tc.name, tc.scoped, tc.caps...).ID)(http.MethodPost, "/scripts", both, http.StatusForbidden, nil)
	}
	refused := func(method, path, body string, status int, want string) {
		t.Helper()
		var out struct{ Error string }
		f.call(method, path, body, status, &out)
		if out.Error != want {
			t.Fatalf("%s %s = %q, want %q", path, body, out.Error, want)
		}
	}
	for _, body := range []string{`{}`, `{"preInstall":null}`, `{"preInstall":{"scriptId":"x","revision":1},"postInstall":null,"uninstall":null}`,
		`{"preInstall":{"scriptId":"` + pre.String() + `","revision":0},"postInstall":null,"uninstall":null}`, `{"preInstall":null,"postInstall":null}`} {
		f.call(http.MethodPost, "/scripts", body, http.StatusBadRequest, nil)
	}
	refused(http.MethodPost, "/scripts", scriptsBody(t, &scriptChoice{pre, 2}, nil), http.StatusConflict, "script-changed")
	// A signed-in user can stop or alter their own script, so none may release a package.
	for _, runAs := range []string{"signed-in-user", "daemon-non-root"} {
		other := f.script(t, "Runs as "+runAs, runAs)
		refused(http.MethodPost, "/scripts", scriptsBody(t, &scriptChoice{other, 1}, nil), http.StatusConflict, "script-unavailable")
		refused(http.MethodPost, "/scripts", scriptsBody(t, nil, &scriptChoice{other, 1}), http.StatusConflict, "script-unavailable")
	}
	refused(http.MethodPost, "/scripts", scriptsBody(t, &scriptChoice{uuid.New(), 1}, nil), http.StatusConflict, "script-unavailable")

	const facts = `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.scripts-changed' AND subject_id=$1`
	if n := f.count(t, facts, f.item); n != 0 {
		t.Fatalf("refused changes left %d facts", n)
	}

	got := f.attach(t, &scriptChoice{pre, 1}, &scriptChoice{post, 1})
	if got.PreInstall == nil || got.PreInstall.ScriptID != pre.String() || got.PreInstall.ApprovedRevision != 1 || got.PreInstall.State != pkgcatalogue.ScriptApproved || got.PostInstall == nil || got.PostInstall.ScriptID != post.String() {
		t.Fatalf("attached scripts = %+v", got)
	}
	f.attach(t, &scriptChoice{pre, 1}, &scriptChoice{post, 1})
	want, err := json.Marshal(map[string]any{"schemaVersion": 1, "itemId": f.item, "sessionId": f.owner.ID, "preinstallScriptId": pre, "preinstallScriptRevision": 1,
		"postinstallScriptId": post, "postinstallScriptRevision": 1, "uninstallScriptId": nil, "uninstallScriptRevision": nil})
	if err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, facts, f.item); n != 1 {
		t.Fatalf("a repeat left %d facts, want 1", n)
	}
	if n := f.count(t, facts+` AND actor_user_id=$2 AND data=$3::text::jsonb`, f.item, f.owner.UserID, string(want)); n != 1 {
		t.Fatal("the fact does not name both scripts, their revisions and the session")
	}

	refused(http.MethodPost, "/delivery-route", `{"deliveryRoute":"patcher"}`, http.StatusConflict, "scripts-attached")

	// A new revision of one script does not stop a change to the other.
	f.revise(t, pre, "", "root", 2)
	var detail pkgcatalogue.ItemDetail
	f.call(http.MethodGet, "", "", http.StatusOK, &detail)
	if detail.Scripts == nil || detail.Scripts.PreInstall.State != pkgcatalogue.ScriptChanged || detail.Scripts.PreInstall.LatestRevision != 2 || detail.Scripts.PostInstall.State != pkgcatalogue.ScriptApproved {
		t.Fatalf("item after an edit = %+v", detail.Scripts)
	}
	if got := f.attach(t, &scriptChoice{pre, 1}, nil); got.PreInstall.State != pkgcatalogue.ScriptChanged || got.PostInstall != nil {
		t.Fatalf("after detaching the other script = %+v", got)
	}
	f.attach(t, nil, nil)
	// A fleet-wide custom holder with both software.manage and scripts.manage can
	// attach and detach package scripts.
	combined := customRoleSession("software and script manager", false, authz.FleetRead, authz.SoftwareManage, authz.ScriptsRun, authz.ScriptsManage)
	f.catalogueCall(t, router, combined.ID)(http.MethodPost, "/scripts", scriptsBody(t, &scriptChoice{post, 1}, nil), http.StatusOK, nil)
	f.catalogueCall(t, router, combined.ID)(http.MethodPost, "/scripts", scriptsBody(t, nil, nil), http.StatusOK, nil)
	detail = pkgcatalogue.ItemDetail{}
	f.call(http.MethodGet, "", "", http.StatusOK, &detail)
	if detail.Scripts != nil {
		t.Fatalf("a detached item still lists %+v", detail.Scripts)
	}
	f.call(http.MethodPost, "/delivery-route", `{"deliveryRoute":"patcher"}`, http.StatusOK, nil)
	refused(http.MethodPost, "/scripts", both, http.StatusConflict, "delivery-route")
}

// The whole order on one Mac, through the console routes and the Mac's own script
// work: nothing is sent before exit 0, an acknowledgement starts nothing, and the
// assignment is verified only when the second script passes.
func TestPackageScriptsRunAroundTheInstall(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	pre, post := f.script(t, "Quit the app", "root"), f.script(t, "Write the licence", "root")
	f.attach(t, &scriptChoice{pre, 1}, &scriptChoice{post, 1})
	assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.observe(t)
	f.expect(t, pkgcatalogue.StateScriptAgent, 0)
	if n := f.steps(t, "pre-install"); n != 0 {
		t.Fatalf("a Mac with no runner has %d steps", n)
	}
	// Nor can the server sign for a runner that holds a key it does not know.
	f.reportStatus(t, `"trustState":"ready","keyEpoch":9,"keyFingerprint":"`+strings.Repeat("A", 43)+`","pinned":false`)
	f.expect(t, pkgcatalogue.StateScriptAgent, 0)
	f.reportRunner(t)
	if got := step(t, f.expect(t, pkgcatalogue.StatePreinstallPending, 0), "pre-install"); got.State != pkgcatalogue.StepWaiting {
		t.Fatalf("a new step = %+v, want waiting", got)
	}

	payload, entry := f.entry(t, "pre-install")
	var mac string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT e.name FROM managed_endpoints e JOIN script_work_devices d ON d.device_id=e.id`).Scan(&mac); err != nil {
		t.Fatal(err)
	}
	parameters := map[string]string{}
	for _, parameter := range entry.Parameters {
		parameters[parameter.Name] = parameter.Value
	}
	if entry.Purpose != "package" || entry.Trigger != "package" || entry.RunAs != "root" || entry.ScriptID != pre.String() || entry.Schedule.Kind != "once" || len(parameters) != 6 ||
		parameters["PARAM_MODE"] != "quiet" || parameters["PARAM_MAC"] != mac || parameters["BREWMDM_PACKAGE_NAME"] != toolItem.DisplayName || parameters["BREWMDM_PACKAGE_VERSION"] != f.first.TargetVersion ||
		parameters["BREWMDM_PACKAGE_IDENTIFIER"] != toolItem.TargetBundleIdentifier || parameters["BREWMDM_PACKAGE_STAGE"] != "pre-install" {
		t.Fatalf("signed entry = %+v", entry)
	}
	if got := step(t, f.expect(t, pkgcatalogue.StatePreinstallPending, 0), "pre-install"); got.State != pkgcatalogue.StepSent {
		t.Fatalf("a collected step = %+v, want sent", got)
	}
	f.report(t, payload, entry, 1)
	failed := step(t, f.expect(t, pkgcatalogue.StatePreinstallFailed, 0), "pre-install")
	if failed.State != pkgcatalogue.StepFailed || failed.ExitCode == nil || *failed.ExitCode != 1 || failed.EndedAt == nil || failed.Retryable {
		t.Fatalf("a first failure = %+v", failed)
	}
	var output pkgcatalogue.ScriptOutput
	outputPath := "/script-steps/" + failed.ID + "/output"
	f.call(http.MethodGet, outputPath, "", http.StatusOK, &output)
	if output.StepID != failed.ID || output.Outcome != "exited" || output.ExitCode == nil || *output.ExitCode != 1 || output.Stdout.Text != "fixture output" || output.Stderr.Text != "fixture error" {
		t.Fatalf("output = %+v", output)
	}
	router, _ := f.cataloguePolicyRouter(t, f.enrolment)
	f.catalogueCall(t, router, session(f.ctx, t, f.h, "auditor").ID)(http.MethodGet, outputPath, "", http.StatusForbidden, nil)
	f.catalogueCall(t, router, session(f.ctx, t, f.h, "operator").ID)(http.MethodGet, outputPath, "", http.StatusOK, nil)
	f.call(http.MethodGet, "/script-steps/"+uuid.NewString()+"/output", "", http.StatusNotFound, nil)

	// The next try waits for inventory from after the failure.
	f.expect(t, pkgcatalogue.StatePreinstallFailed, 0)
	f.observe(t)
	f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
	f.run(t, "pre-install", 0)
	f.expect(t, pkgcatalogue.StateQueued, 1)

	install, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, install, "Acknowledged")
	f.expect(t, pkgcatalogue.StateAcknowledged, 1)
	if n := f.steps(t, "post-install"); n != 0 {
		t.Fatalf("an acknowledgement started %d post-install scripts", n)
	}
	installed := tool(f.first.TargetVersion)
	f.answerInventory(t, f.enrolment, apps(installed))
	f.expect(t, pkgcatalogue.StatePostinstallPending, 1)

	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for try := 1; try <= limits.AssignmentAttempts; try++ {
		f.run(t, "post-install", 3)
		failed = step(t, f.expect(t, pkgcatalogue.StatePostinstallFailed, 1), "post-install")
		if failed.Retryable != (try == limits.AssignmentAttempts) {
			t.Fatalf("after %d failures the step = %+v", try, failed)
		}
		f.observe(t, installed)
		if try < limits.AssignmentAttempts {
			f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
		}
	}
	f.expect(t, pkgcatalogue.StatePostinstallFailed, 1)
	retry := func(want bool) {
		t.Helper()
		var out struct{ Reset bool }
		f.call(http.MethodPost, "/script-steps/"+failed.ID+"/retry", "{}", http.StatusOK, &out)
		if out.Reset != want {
			t.Fatalf("retry reset = %t, want %t", out.Reset, want)
		}
	}
	retry(true)
	retry(false)
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.delivery-retried' AND subject_id=$1 AND data->>'scriptStepId'=$2 AND NOT data ? 'deliveryId'`, f.item, failed.ID); n != 1 {
		t.Fatalf("the retry left %d facts, want 1", n)
	}
	f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
	f.run(t, "post-install", 0)
	f.expect(t, pkgcatalogue.StateVerified, 1)
	f.expect(t, pkgcatalogue.StateVerified, 1)
	if n := f.steps(t, "pre-install"); n != 2 {
		t.Fatalf("pre-install ran %d times, want 2", n)
	}
}

// A retry allows more tries. It does not let one start on inventory from before the
// failure, because the Mac may have changed since.
func TestRetriedPackageScriptWaitsForNewerInventory(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
	f.ready(t)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	var failed pkgcatalogue.ScriptStep
	for try := 1; try <= limits.AssignmentAttempts; try++ {
		f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
		f.run(t, "pre-install", 1)
		failed = step(t, f.expect(t, pkgcatalogue.StatePreinstallFailed, 0), "pre-install")
		if try < limits.AssignmentAttempts {
			f.observe(t)
		}
	}
	var out struct{ Reset bool }
	f.call(http.MethodPost, "/script-steps/"+failed.ID+"/retry", "{}", http.StatusOK, &out)
	if !failed.Retryable || !out.Reset {
		t.Fatalf("retry of %+v reset = %t", failed, out.Reset)
	}
	if got := step(t, f.expect(t, pkgcatalogue.StatePreinstallFailed, 0), "pre-install"); got.ID != failed.ID || got.Retryable {
		t.Fatalf("the step after a retry = %+v, want %s waiting for inventory", got, failed.ID)
	}
	f.observe(t)
	f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
	if n := f.steps(t, "pre-install"); n != limits.AssignmentAttempts+1 {
		t.Fatalf("pre-install ran %d times, want %d", n, limits.AssignmentAttempts+1)
	}
}

// Missing evidence is never a pass. A script the Mac did not collect is asked for
// again; one it collected and never answered has failed, even if a pass arrives
// after the deadline.
func TestPackageIsNotSentWithoutTheScriptsResult(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
	f.ready(t)
	first := step(t, f.expect(t, pkgcatalogue.StatePreinstallPending, 0), "pre-install")
	f.lapse(t)
	second := step(t, f.expect(t, pkgcatalogue.StatePreinstallPending, 0), "pre-install")
	if second.ID == first.ID || f.count(t, `SELECT count(*) FROM mdm_package_catalogue_script_steps WHERE id=$1 AND closed_reason='not-issued'`, first.ID) != 1 {
		t.Fatalf("an uncollected script was not asked for again: %+v", second)
	}
	if f.count(t, `SELECT count(*) FROM mdm_package_catalogue_script_steps s JOIN managed_script_run_requests q ON q.id=s.request_id
 WHERE s.id=$1 AND q.completed_at=s.closed_at AND q.closed_reason='expired'`, first.ID) != 1 {
		t.Fatal("uncollected package script request lacks an expiry reason")
	}
	payload, entry := f.entry(t, "pre-install")
	f.lapse(t)
	if got := step(t, f.expect(t, pkgcatalogue.StatePreinstallFailed, 0), "pre-install"); got.ID != second.ID || got.State != pkgcatalogue.StepNoResult || got.ExitCode != nil {
		t.Fatalf("a script with no result = %+v", got)
	}
	f.report(t, payload, entry, 0)
	f.expect(t, pkgcatalogue.StatePreinstallFailed, 0)
	f.observe(t)
	if got := step(t, f.expect(t, pkgcatalogue.StatePreinstallPending, 0), "pre-install"); got.ID == second.ID {
		t.Fatal("a late result was taken for a pass")
	}
}

// A result that arrives after the deadline is not a pass, even when nothing has
// closed the step yet. The Mac may have been offline: its script runs again.
func TestLatePackageScriptResultIsNotAPass(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
	f.ready(t)
	f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
	payload, entry := f.entry(t, "pre-install")
	f.lapse(t)
	f.report(t, payload, entry, 0)
	first := step(t, f.expect(t, pkgcatalogue.StatePreinstallFailed, 0), "pre-install")
	if first.State != pkgcatalogue.StepNoResult || first.ExitCode != nil {
		t.Fatalf("a late result = %+v", first)
	}
	f.observe(t)
	if again := step(t, f.expect(t, pkgcatalogue.StatePreinstallPending, 0), "pre-install"); again.ID == first.ID {
		t.Fatal("the script was not asked for again")
	}
	f.run(t, "pre-install", 0)
	f.expect(t, pkgcatalogue.StateQueued, 1)
}

// One pass lets one package through.
func TestEachPackageNeedsItsOwnPreinstallPass(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
	f.ready(t)
	f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
	f.run(t, "pre-install", 0)
	f.expect(t, pkgcatalogue.StateQueued, 1)
	f.failInstall(t, f.enrolment)
	f.reconcile(t)
	f.observe(t)
	f.expect(t, pkgcatalogue.StatePreinstallPending, 1)
	f.run(t, "pre-install", 0)
	f.expect(t, pkgcatalogue.StateQueued, 2)
}

// An edited script stops before the Mac collects it, and nothing is sent until
// someone approves the new revision.
func TestEditedPackageScriptNeedsApprovalAgain(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	script := f.script(t, "Quit the app", "root")
	f.attach(t, &scriptChoice{script, 1}, nil)
	f.ready(t)
	f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
	f.revise(t, script, "", "root", 2)
	if payload := f.collect(t); len(payload.Entries) != 0 {
		t.Fatalf("the Mac was given an edited script: %+v", payload.Entries)
	}
	f.expect(t, pkgcatalogue.StateScriptApproval, 0)
	f.expect(t, pkgcatalogue.StateScriptApproval, 0)
	f.attach(t, &scriptChoice{script, 2}, nil)
	f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
	if _, entry := f.entry(t, "pre-install"); entry.Revision != 2 {
		t.Fatalf("the Mac was given revision %d, want the approved 2", entry.Revision)
	}
}

// The background sweep follows the same order as the console's reconcile.
func TestCatalogueSweepRunsPackageScripts(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	sweep := func(state string, deliveries int) {
		t.Helper()
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		if got, n := f.status(t), f.deliveries(t, f.enrolment); got.State != state || n != deliveries {
			t.Fatalf("after the sweep: %s with %d packages, want %s with %d. Scripts: %+v", got.State, n, state, deliveries, got.Scripts)
		}
	}
	sweep(pkgcatalogue.StateAwaitingInventory, 0)
	f.answerStandingInventory(t, f.enrolment, apps())
	sweep(pkgcatalogue.StatePreinstallPending, 0)
	f.run(t, "pre-install", 0)
	sweep(pkgcatalogue.StateQueued, 1)
	install, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, install, "Acknowledged")
	sweep(pkgcatalogue.StateAcknowledged, 1)
	f.answerStandingInventory(t, f.enrolment, apps(tool(f.first.TargetVersion)))
	sweep(pkgcatalogue.StatePostinstallPending, 1)
	f.run(t, "post-install", 0)
	sweep(pkgcatalogue.StateVerified, 1)
}

// dependent assigns a second app to the Mac that needs this item first.
func (f packageScripts) dependent(t *testing.T) deliveryFixture {
	t.Helper()
	second := f.deliveryFixture
	input := toolItem
	input.DisplayName, input.InstallerIdentifier, input.TargetBundleIdentifier = "Example Helper", "com.example.helper.pkg", "com.example.helper"
	item, _, err := f.service.CreateItem(f.ctx, f.owner, input)
	if err != nil {
		t.Fatal(err)
	}
	second.item = uuid.MustParse(item.ID)
	second.first = second.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Identifier, p.BundleID = input.InstallerIdentifier, input.TargetBundleIdentifier
	})
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, second.item, pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: f.enrolment.String(),
		VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: second.first.ID, PrerequisiteItemID: f.item.String()}); err != nil {
		t.Fatal(err)
	}
	return second
}

// An app whose post-install script has not passed does not yet satisfy an
// assignment that depends on it.
func TestPrerequisiteWaitsForThePostinstallScript(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)

	second := f.dependent(t)

	f.reconcile(t)
	f.answerStandingInventory(t, f.enrolment, apps())
	f.expect(t, pkgcatalogue.StateQueued, 1)
	install, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, install, "Acknowledged")
	f.answerStandingInventory(t, f.enrolment, apps(tool(f.first.TargetVersion)))
	f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
	if got := second.target(t, f.enrolment); got.State != pkgcatalogue.StateWaitingPrerequisite || got.Prerequisite == nil || got.Prerequisite.Reason != pkgcatalogue.PrerequisiteAppScriptUnfinished || got.Prerequisite.ItemID != f.item.String() {
		t.Fatalf("the dependent item = %+v, prerequisite %+v", got, got.Prerequisite)
	}
	f.run(t, "post-install", 0)
	f.expect(t, pkgcatalogue.StateVerified, 1)
	if got := second.target(t, f.enrolment); got.State != pkgcatalogue.StateInstallPending || got.Prerequisite != nil {
		t.Fatalf("the dependent item after the script passed = %+v", got)
	}
}

// A key that was replaced without its signature may only have missed its wrapping
// key. The Mac that holds it gets no package script while the key does not open,
// and gets one once the right wrapping key opens it again.
func TestPackageScriptsUseARestoredPolicyKey(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	// Only a signed-in Owner of an instance with an address may replace a key.
	f.exec(t, `UPDATE brewmdm_instance_identity SET public_origin='https://console.example.test' WHERE singleton`)
	pre := f.script(t, "Quit the app", "root")
	f.attach(t, &scriptChoice{pre, 1}, nil)
	// replace moves the server to a new key under another wrapping key, which opens
	// none of the keys before it.
	replace := func(material byte) policy.WrappingKeyProvider {
		t.Helper()
		keys, err := policy.NewStaticWrappingKeyProvider(1, bytes.Repeat([]byte{material}, 32))
		if err != nil {
			t.Fatal(err)
		}
		service := policy.NewService(f.h.ApplicationPool(), keys, audit.NewPostgresAppender())
		before, err := service.SigningKeys(f.ctx, f.owner)
		if err != nil {
			t.Fatal(err)
		}
		var left int64
		for _, key := range before.Keys {
			if key.Opens {
				t.Fatalf("the new wrapping key opens key %d", key.Epoch)
			}
			left += key.Macs
		}
		if err := service.ChangeSigningKey(f.ctx, f.owner, before.Keys[0].Epoch, &left); err != nil {
			t.Fatal(err)
		}
		return keys
	}
	right := replace(8)
	f.ready(t)
	wrong := replace(9)
	for _, test := range []struct {
		name  string
		keys  policy.WrappingKeyProvider
		state string
		steps int
	}{
		{"no wrapping key to try", nil, pkgcatalogue.StateScriptAgent, 0},
		{"the wrong wrapping key", wrong, pkgcatalogue.StateScriptAgent, 0},
		{"the right wrapping key", right, pkgcatalogue.StatePreinstallPending, 1},
	} {
		f.service.SetPolicyKeys(test.keys)
		f.expect(t, test.state, 0)
		if n := f.steps(t, "pre-install"); n != test.steps {
			t.Fatalf("%s: %d scripts started, want %d", test.name, n, test.steps)
		}
	}
}

// The signer does not wait for an administrator, or the sweep, who holds the item or
// one of its scripts. That must hold back the item's own scripts only.
func TestLockedPackageScriptHoldsBackNoOther(t *testing.T) {
	t.Parallel()
	for name, lock := range map[string]string{
		"item":   `SELECT 1 FROM mdm_package_catalogue_items WHERE preinstall_script_id=$1 FOR UPDATE`,
		"script": `SELECT 1 FROM managed_scripts WHERE id=$1 FOR UPDATE`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			pre, library := f.script(t, "Quit the app", "root"), f.script(t, "Tidy the logs", "root")
			f.attach(t, &scriptChoice{pre, 1}, nil)
			f.reportRunner(t)
			if _, err := f.install(t, "fixture-locked-package-script"); err != nil {
				t.Fatal(err)
			}
			f.exec(t, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at)
 SELECT gen_random_uuid(),$1,1,device_id,'run-now',$2,now(),now()+interval '1 day' FROM mdm_package_catalogue_mac_requests`, library, f.owner.UserID)
			given := func(want ...uuid.UUID) {
				t.Helper()
				got := map[string]bool{}
				for _, entry := range f.collect(t).Entries {
					got[entry.ScriptID] = true
				}
				if len(got) != len(want) || slices.ContainsFunc(want, func(id uuid.UUID) bool { return !got[id.String()] }) {
					t.Fatalf("the Mac was given %v, want %v", got, want)
				}
			}
			for range 2 { // Before the Mac has any document, then with one that holds both.
				tx, err := f.h.MigrationPool().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				if held, err := tx.Exec(f.ctx, lock, pre); err != nil || held.RowsAffected() != 1 {
					t.Fatalf("lock = %v, %v", held, err)
				}
				given(library)
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				given(library, pre)
			}
			f.exec(t, `UPDATE managed_script_run_requests SET completed_at=now() WHERE script_id=$1`, library)
			f.run(t, "pre-install", 0)
			f.asks(t, pkgcatalogue.MacRequestPackageSent, 1)
		})
	}
}
