package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/policykeytest"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// rootScriptFixture is one library script behind the console's routes, with a
// Mac that asks for its work through the device routes.
type rootScriptFixture struct {
	*scriptWorkFixture
	console  http.Handler
	draft    managedscript.Draft
	script   string
	revision int64
}

func newRootScriptFixture(t *testing.T) *rootScriptFixture {
	t.Helper()
	f := &rootScriptFixture{scriptWorkFixture: newScriptWorkFixture(t), revision: 1}
	router := chi.NewRouter()
	if err := MountManagedScriptRoutes(router, &ManagedScriptRoutesConfig{
		Sessions: fixedBaselineSessions{session: f.owner}, Service: managedscript.NewService(f.h.ApplicationPool()), ExpectedOrigin: endpointTestOrigin, RequestBytes: managedscript.RequestBytes(),
	}); err != nil {
		t.Fatal(err)
	}
	f.console = router
	f.draft = managedscript.Draft{Interpreter: "zsh", ExecutionContext: managedscript.ContextRoot, Body: "echo \"$PARAM_GREETING\"",
		Parameters: []managedscript.Parameter{{Name: "PARAM_GREETING", Value: "it's $(id)"}}, TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096}
	var created managedscript.Script
	f.ask(t, http.MethodPost, "/api/v1/scripts", managedscript.CreateInput{Name: "Root fixture", Draft: f.draft}, http.StatusCreated, &created)
	if created.ExecutionContext != managedscript.ContextRoot {
		t.Fatalf("the saved script runs as %q", created.ExecutionContext)
	}
	f.script = created.ID
	return f
}

// ask sends one console request.
func (f *rootScriptFixture) ask(t *testing.T, method, path string, body any, want int, out any) {
	t.Helper()
	raw := []byte{}
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	response := httptest.NewRecorder()
	f.console.ServeHTTP(response, ownerScriptRequest(method, path, string(raw)))
	if response.Code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, response.Code, response.Body, want)
	}
	if out != nil {
		if err := json.Unmarshal(response.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *rootScriptFixture) path(suffix string) string { return "/api/v1/scripts/" + f.script + suffix }

func (f *rootScriptFixture) assign(t *testing.T, approved int64, frequency string, interval, retries, want int) {
	t.Helper()
	f.ask(t, http.MethodPut, f.path("/assignments"), map[string]any{"assignments": []managedscript.AssignmentInput{{
		ApprovedRevision: approved, GroupID: f.group, Frequency: frequency, IntervalSeconds: interval, RetryCount: retries,
	}}}, want, nil)
	if want == http.StatusOK && (frequency == managedscript.FrequencyOnce || frequency == managedscript.FrequencyRecurring) {
		f.useDeliveryFixture(t)
	}
}

func (f *rootScriptFixture) withdraw(t *testing.T) {
	t.Helper()
	f.ask(t, http.MethodPut, f.path("/assignments"), map[string]any{"assignments": []any{}}, http.StatusOK, nil)
}

func (f *rootScriptFixture) runScript(t *testing.T, approved int64, want int) managedscript.RunRequest {
	t.Helper()
	var reply struct{ Requests []managedscript.RunRequest }
	body := map[string]any{"deviceIds": []string{f.mac.id}, "approvedRevision": approved}
	if want != http.StatusCreated {
		f.ask(t, http.MethodPost, f.path("/runs"), body, want, nil)
		return managedscript.RunRequest{}
	}
	f.ask(t, http.MethodPost, f.path("/runs"), body, want, &reply)
	if len(reply.Requests) != 1 {
		t.Fatalf("Run now returned %d requests, want 1", len(reply.Requests))
	}
	return reply.Requests[0]
}

func (f *rootScriptFixture) revise(t *testing.T) {
	t.Helper()
	f.ask(t, http.MethodPost, f.path("/revisions"), f.draft, http.StatusCreated, nil)
	f.revision++
}

func (f *rootScriptFixture) read(t *testing.T) managedscript.Script {
	t.Helper()
	var script managedscript.Script
	f.ask(t, http.MethodGet, f.path(""), nil, http.StatusOK, &script)
	return script
}

// next returns the Mac's next document, as if a minute had passed.
func (f *rootScriptFixture) next(t *testing.T) protocol.ScriptWorkPayloadV1 {
	t.Helper()
	f.nextMinute(t)
	payload, _ := f.work(t, f.mac)
	return payload
}

func (f *rootScriptFixture) none(t *testing.T, why string) {
	t.Helper()
	if payload := f.next(t); len(payload.Entries) != 0 {
		t.Fatalf("%s: the Mac still gets %d entries", why, len(payload.Entries))
	}
}

func (f *rootScriptFixture) only(t *testing.T, trigger string) (protocol.ScriptWorkPayloadV1, protocol.ScriptWorkEntryV1) {
	t.Helper()
	payload := f.next(t)
	if len(payload.Entries) != 1 {
		t.Fatalf("the Mac gets %d entries, want one %s", len(payload.Entries), trigger)
	}
	entry := payload.Entries[0]
	if entry.Trigger != trigger || entry.ScriptID != f.script || entry.Revision != uint64(f.revision) || entry.RunAs != f.draft.ExecutionContext || entry.Body != f.draft.Body || (trigger == "assignment") != (entry.EntryID == f.script) { // #nosec G115 -- a small fixture revision.
		t.Fatalf("wrong %s entry: %+v", trigger, entry)
	}
	return payload, entry
}

// An administrator writes, approves and assigns a root script. A Mac whose agent
// has no script runner is sent nothing and says so. The Mac then runs what the
// server signed, and both histories say who it ran as.
func TestRootScriptFromConsoleToRunHistory(t *testing.T) {
	t.Parallel()
	f := newRootScriptFixture(t)
	// Nothing but the exact current revision can be approved.
	for _, approved := range []int64{0, 2} {
		f.assign(t, approved, "once", 0, 0, http.StatusBadRequest)
		f.runScript(t, approved, http.StatusBadRequest)
	}
	f.ask(t, http.MethodPost, f.path("/runs"), map[string]any{"deviceIds": []string{f.mac.id}}, http.StatusBadRequest, nil)
	f.assign(t, 1, "once", 0, 0, http.StatusOK)

	f.send(t, http.MethodGet, agentScriptWorkPath, f.mac.token, nil, http.StatusNoContent)
	if script := f.read(t); script.AgentUpdateNeeded != 1 || !script.LatestRevisionApproved {
		t.Fatalf("a script for a Mac with no runner = %+v", script)
	}
	if request := f.runScript(t, 1, http.StatusCreated); !request.AgentUpdateNeeded {
		t.Fatal("Run now does not say that this Mac needs a newer agent")
	}
	if signed := f.count(t, `SELECT count(*) FROM script_work_documents`); signed != 0 {
		t.Fatalf("signed %d documents for an agent with no runner", signed)
	}

	f.reportRunner(t, f.mac)
	if script := f.read(t); script.AgentUpdateNeeded != 0 {
		t.Fatalf("%d Macs still need a newer agent", script.AgentUpdateNeeded)
	}
	request := f.runScript(t, 1, http.StatusCreated)
	if request.AgentUpdateNeeded {
		t.Fatal("Run now still asks for a newer agent")
	}
	payload := f.next(t)
	assigned, asked := workEntry(t, payload, f.script), workEntry(t, payload, request.ID)
	if len(payload.Entries) != 2 || assigned.RunAs != "root" || asked.RunAs != "root" || asked.Trigger != "run-now" ||
		!slices.Equal(assigned.Parameters, []protocol.ScriptWorkParameterV1{{Name: "PARAM_GREETING", Value: "it's $(id)"}}) || assigned.Body != f.draft.Body {
		t.Fatalf("signed entries = %+v", payload.Entries)
	}
	passed, interrupted := runOf(payload, assigned, 0), runOf(payload, asked, 0)
	interrupted.Outcome, interrupted.ExitCode, interrupted.MayStillBeRunning = "interrupted", nil, true
	f.report(t, f.mac, passed, http.StatusOK)
	f.report(t, f.mac, interrupted, http.StatusOK)
	f.none(t, "both runs reported")

	for _, target := range []string{f.path("/runs"), "/api/v1/devices/" + f.mac.id + "/script-runs"} {
		var all, failed struct{ Items []managedscript.RunView }
		f.ask(t, http.MethodGet, target, nil, http.StatusOK, &all)
		f.ask(t, http.MethodGet, target+"?failed=true", nil, http.StatusOK, &failed)
		if len(all.Items) != 2 || len(failed.Items) != 1 {
			t.Fatalf("%s lists %d runs and %d failures, want 2 and 1", target, len(all.Items), len(failed.Items))
		}
		for _, run := range all.Items {
			if run.RunAs == nil || *run.RunAs != "root" || run.ScriptID != f.script || run.DeviceID != f.mac.id {
				t.Fatalf("%s: run = %+v", target, run)
			}
		}
		if run := failed.Items[0]; run.RunID != interrupted.RunID || run.Outcome != "interrupted" || !run.MayStillBeRunning || run.Trigger != "run-now" {
			t.Fatalf("%s: failed run = %+v", target, run)
		}
	}
	if script := f.read(t); script.Runs != 2 || script.FailedRuns != 1 {
		t.Fatalf("the library counts %d runs and %d failures", script.Runs, script.FailedRuns)
	}
}

// waitFor reports the entries that this Mac holds until someone signs in.
func (f *rootScriptFixture) waitFor(t *testing.T, entries ...string) {
	t.Helper()
	waiting := make([]protocol.ScriptWorkWaitingV1, 0, len(entries))
	for _, entry := range entries {
		waiting = append(waiting, protocol.ScriptWorkWaitingV1{EntryID: entry, Reason: protocol.ScriptWorkV1WaitingReasonNoSignedInUser})
	}
	raw, err := json.Marshal(waiting)
	if err != nil {
		t.Fatal(err)
	}
	status := strings.Replace(runnerStatus, `"waiting":[]`, `"waiting":`+string(raw), 1)
	status = strings.Replace(status, `"trustState":"ready"`, fmt.Sprintf(`"trustState":"ready","keyEpoch":%d,"keyFingerprint":%q,"pinned":false`, f.root.SigningKeyEpoch, keyFingerprint(t, f.root)), 1)
	f.send(t, http.MethodPut, agentScriptWorkStatusPath, f.mac.token, []byte(status), http.StatusNoContent)
}

type runPage struct {
	Items          []managedscript.RunView
	WaitingForUser []managedscript.WaitingRun
}

// pages reads the script's history and the Mac's, which must agree.
func (f *rootScriptFixture) pages(t *testing.T, query string, runs, waiting int) runPage {
	t.Helper()
	var page runPage
	for _, target := range []string{f.path("/runs"), "/api/v1/devices/" + f.mac.id + "/script-runs"} {
		page = runPage{}
		f.ask(t, http.MethodGet, target+query, nil, http.StatusOK, &page)
		if len(page.Items) != runs || len(page.WaitingForUser) != waiting {
			t.Fatalf("%s%s lists %d runs and %d waiting, want %d and %d", target, query, len(page.Items), len(page.WaitingForUser), runs, waiting)
		}
	}
	return page
}

// Changing only who a script runs as is a new revision that needs its own
// approval. A script for the signed-in user then waits on a Mac with nobody signed
// in. It shows as waiting, never as a failure, even when a request expires unrun.
func TestUserScriptWaitsForSomeoneToSignIn(t *testing.T) {
	t.Parallel()
	f := newRootScriptFixture(t)
	f.reportRunner(t, f.mac)
	f.assign(t, 1, "once", 0, 1, http.StatusOK)
	f.only(t, "assignment")

	f.draft.ExecutionContext = managedscript.ContextSignedInUser
	f.revise(t)
	script := f.read(t)
	if script.ExecutionContext != managedscript.ContextSignedInUser || script.LatestRevisionApproved || len(script.AssignmentList) != 0 || script.Revisions[1].ExecutionContext != managedscript.ContextRoot {
		t.Fatalf("after a change of user the script = %+v", script)
	}
	f.none(t, "a change of user nobody approved")
	f.assign(t, 1, "once", 0, 1, http.StatusBadRequest)
	f.runScript(t, 1, http.StatusBadRequest)

	f.assign(t, 2, "once", 0, 1, http.StatusOK)
	f.only(t, "assignment")
	request := f.runScript(t, 2, http.StatusCreated).ID
	payload := f.next(t)
	asked := workEntry(t, payload, request)
	if len(payload.Entries) != 2 || asked.RunAs != "signed-in-user" || asked.Trigger != "run-now" {
		t.Fatalf("signed entries = %+v", payload.Entries)
	}
	f.pages(t, "", 0, 0)
	f.waitFor(t, f.script, request)
	f.pages(t, "?failed=true", 0, 0)
	triggers := []string{}
	for _, item := range f.pages(t, "", 0, 2).WaitingForUser {
		if item.DeviceID != f.mac.id || item.DeviceName == "" || item.ScriptID != f.script || item.ScriptName != "Root fixture" || item.ScriptRevision != 2 || item.ReportedAt.IsZero() {
			t.Fatalf("waiting script = %+v", item)
		}
		triggers = append(triggers, item.Trigger)
	}
	if slices.Sort(triggers); !slices.Equal(triggers, []string{"assignment", "run-now"}) {
		t.Fatalf("waiting triggers = %v", triggers)
	}
	var other runPage
	if f.ask(t, http.MethodGet, "/api/v1/devices/"+f.other.id+"/script-runs", nil, http.StatusOK, &other); len(other.WaitingForUser) != 0 {
		t.Fatalf("another Mac waits for %+v", other.WaitingForUser)
	}

	// Nobody signed in before the Run now expired.
	f.expireScriptRequests(t, f.mac)
	f.report(t, f.mac, unstartedRun(payload, asked), http.StatusOK)
	if run := f.pages(t, "", 1, 1).Items[0]; run.Failed || run.Outcome != "not-started" || run.RunAs == nil || *run.RunAs != "signed-in-user" {
		t.Fatalf("a request that waited until it expired = %+v", run)
	}
	f.pages(t, "?failed=true", 0, 0)
	if script := f.read(t); script.Runs != 1 || script.FailedRuns != 0 {
		t.Fatalf("the library counts %d runs and %d failures, want 1 and 0", script.Runs, script.FailedRuns)
	}

	// Someone signs in. A run that starts and fails is a failure, and is retried as
	// the same user.
	payload, entry := f.only(t, "assignment")
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)
	if run := f.pages(t, "?failed=true", 1, 0).Items[0]; run.ExitCode == nil || *run.ExitCode != 3 {
		t.Fatalf("failed run = %+v", run)
	}
	f.pages(t, "", 2, 0)
	f.only(t, "retry")
}

func (f *rootScriptFixture) expireScriptRequests(t *testing.T, mac workMac) {
	t.Helper()
	f.exec(t, `UPDATE managed_script_run_requests SET requested_at=now()-interval '2 hours', expires_at=now()-interval '1 hour'
		WHERE device_id=$1 AND completed_at IS NULL AND starts_at IS NULL`, mac.id)
}

func unstartedRun(payload protocol.ScriptWorkPayloadV1, entry protocol.ScriptWorkEntryV1) protocol.ScriptWorkRunV1 {
	run := runOf(payload, entry, 0)
	run.Outcome, run.ExitCode, run.StartedAt, run.FinishedAt, run.Stdout = "not-started", nil, nil, nil, ""
	return run
}

// A retry that expires with nobody signed in is no failure, but it is no success
// either. It does not earn the script another set of retries.
func TestUnstartedRetryDoesNotRenewTheRetryCount(t *testing.T) {
	t.Parallel()
	f := newRootScriptFixture(t)
	f.reportRunner(t, f.mac)
	f.draft.ExecutionContext = managedscript.ContextSignedInUser
	f.revise(t)
	f.assign(t, 2, "recurring", 3600, 1, http.StatusOK)
	payload, entry := f.only(t, "assignment")
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)

	payload = f.next(t)
	index := slices.IndexFunc(payload.Entries, func(entry protocol.ScriptWorkEntryV1) bool { return entry.Trigger == "retry" })
	if len(payload.Entries) != 2 || index < 0 {
		t.Fatalf("entries after a failure = %+v, want the assignment and one retry", payload.Entries)
	}
	f.expireScriptRequests(t, f.mac)
	f.report(t, f.mac, unstartedRun(payload, payload.Entries[index]), http.StatusOK)

	payload, entry = f.only(t, "assignment")
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)
	f.only(t, "assignment")
}

// Run now and retries are their own once-only entries. Each needs an approval of
// the exact revision, and closes on its first report.
func TestRootScriptRequestsAndRetries(t *testing.T) {
	t.Parallel()
	f := newRootScriptFixture(t)
	f.reportRunner(t, f.mac)
	request := f.runScript(t, 1, http.StatusCreated).ID
	if again := f.runScript(t, 1, http.StatusCreated).ID; again != request {
		t.Fatal("a second Run now did not reuse the open request")
	}
	payload, entry := f.only(t, "run-now")
	if entry.EntryID != request {
		t.Fatal("the signed entry does not carry the request ID")
	}
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusUnprocessableEntity)
	f.none(t, "a reported Run now")

	// A failed assignment is retried up to its count. Withdrawing the approval ends
	// the retry at once, and a later approval does not bring it back.
	f.assign(t, 1, "once", 0, 1, http.StatusOK)
	payload, entry = f.only(t, "assignment")
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)
	payload, entry = f.only(t, "retry")
	f.withdraw(t)
	f.none(t, "a withdrawn retry")
	// The Mac may have run it before the withdrawal reached it. That run is
	// recorded once and earns no other retry.
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusUnprocessableEntity)
	f.assign(t, 1, "once", 0, 1, http.StatusOK)
	f.none(t, "a spent script approved again")

	// A new revision ends every assignment and leaves the old approval behind.
	f.revise(t)
	if script := f.read(t); len(script.AssignmentList) != 0 || script.LatestRevisionApproved {
		t.Fatalf("approval moved to a new revision: %+v", script.AssignmentList)
	}
	f.assign(t, 1, "once", 0, 1, http.StatusBadRequest)
	f.runScript(t, 1, http.StatusBadRequest)
	f.none(t, "an unapproved revision")
	f.assign(t, 2, "once", 0, 1, http.StatusOK)
	payload, entry = f.only(t, "assignment")
	// The revision is replaced while its run is under way. The failure is recorded,
	// but nobody approved the newer revision, so nothing is retried.
	f.revise(t)
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)
	f.none(t, "a failure of a replaced revision")
	if queued := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE script_id=$1 AND completed_at IS NULL`, f.script); queued != 0 {
		t.Fatalf("%d runs of an unapproved revision are queued", queued)
	}

	// A retry stops when the Mac leaves the assigned group.
	f.assign(t, 3, "once", 0, 1, http.StatusOK)
	payload, entry = f.only(t, "assignment")
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)
	f.only(t, "retry")
	f.together(t, func(exec func(string, ...any)) {
		exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,2,'Work group',sha256('empty'),$2,now(),1)`, f.group, f.owner.UserID)
		exec(`SELECT end_device_group_memberships($1,2,NULL,NULL)`, f.group)
		exec(`UPDATE device_groups SET current_revision=2,updated_at=now() WHERE id=$1`, f.group)
	})
	f.none(t, "a retry after the Mac left the group")

	// Archiving closes an open Run now and still takes the run it started.
	f.withdraw(t)
	f.runScript(t, 3, http.StatusCreated)
	payload, entry = f.only(t, "run-now")
	f.ask(t, http.MethodPost, f.path("/archive"), map[string]any{}, http.StatusNoContent, nil)
	f.none(t, "an archived script")
	f.report(t, f.mac, runOf(payload, entry, 0), http.StatusOK)
}

// The policy never holds a script, whatever is approved and however new the
// agent's policy reader is.
func TestPolicyNeverHoldsAScript(t *testing.T) {
	t.Parallel()
	f := newRootScriptFixture(t)
	f.assign(t, 1, "recurring", 600, 0, http.StatusOK)
	requestID := f.runScript(t, 1, http.StatusCreated).ID
	definition := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Cycle count", ValueType: "integer", Script: &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo 17"}}
	if _, err := customattribute.NewService(f.h.ApplicationPool()).Create(t.Context(), f.owner, 0, []customattribute.Definition{definition}); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`UPDATE managed_script_readiness SET inspection_digest=sha256('fixture'::bytea) WHERE device_id=$1`,
		`UPDATE managed_script_readiness SET inspection_digest=NULL,publication_id=gen_random_uuid(),first_acknowledged_at=now() WHERE device_id=$1`,
	} {
		f.exec(t, statement, f.mac.id)
	}
	readers := []string{"local-homebrew-writes-reader/v1", "managed-scripts-reader/v3", "upgrade-safety-reader/v1", "version-ceilings-enforcement/v1", "version-locking-visibility/v1"}
	token := f.session(t, "policy-v9", deviceauthv2.ReaderCapabilityCandidateSchemaIDV9, readers)
	raw := f.send(t, http.MethodGet, "/agent/v1/policy/effective", token, nil, http.StatusOK).Body.Bytes()
	bundle, err := protocol.DecodeEffectivePolicyTransportV11(raw, readers)
	if err != nil {
		t.Fatal("newer policy did not decode")
	}
	if len(bundle.Payload.ManagedScripts) != 0 {
		t.Fatalf("newer policy carries %d scripts", len(bundle.Payload.ManagedScripts))
	}
	if !slices.Equal(bundle.Payload.Formulae.Required, []string{"homebrew/core/git"}) {
		t.Fatal("newer policy does not carry the expected package terms")
	}
	legacyReaders := []string{readers[0], deviceauthv2.ManagedScriptsReaderCapabilityV2}
	legacy := f.session(t, "policy-v6", deviceauthv2.ReaderCapabilityCandidateSchemaIDV6, legacyReaders)
	raw = f.send(t, http.MethodGet, "/agent/v1/policy/effective", legacy, nil, http.StatusOK).Body.Bytes()
	old, err := protocol.DecodeEffectivePolicyTransportV9(raw, legacyReaders)
	if err != nil {
		t.Fatal("older policy did not decode")
	}
	if len(old.Payload.ManagedScripts) != 0 {
		t.Fatalf("older policy carries %d scripts", len(old.Payload.ManagedScripts))
	}
	if permits := f.count(t, `SELECT (SELECT count(*) FROM managed_script_permits)+(SELECT count(*) FROM managed_script_issuances)`); permits != 0 {
		t.Fatalf("policy issued %d scripts", permits)
	}

	// Only the two standing entries may arrive while Run now is deferred.
	// Match the approved work, but report only fixture labels, never payloads.
	hasRunNow := func(payload protocol.ScriptWorkPayloadV1) bool {
		t.Helper()
		var kinds []string
		for _, entry := range payload.Entries {
			if entry.Revision != 1 || entry.RunAs != managedscript.ContextRoot {
				t.Fatal("script work carries the wrong revision or execution context")
			}
			switch {
			case entry.Purpose == "library" && entry.ScriptID == f.script && entry.EntryID == f.script && entry.Trigger == "assignment":
				kinds = append(kinds, "assignment")
			case entry.Purpose == "attribute" && entry.Attribute != nil && entry.Attribute.DefinitionID == definition.DefinitionID && entry.Attribute.ValueType == definition.ValueType && entry.Trigger == "assignment":
				kinds = append(kinds, "attribute")
			case entry.Purpose == "library" && entry.ScriptID == f.script && entry.EntryID == requestID && entry.Trigger == "run-now":
				kinds = append(kinds, "run-now")
			default:
				t.Fatal("script work carries an unexpected entry")
			}
		}
		slices.Sort(kinds)
		if slices.Equal(kinds, []string{"assignment", "attribute"}) {
			return false
		}
		if !slices.Equal(kinds, []string{"assignment", "attribute", "run-now"}) {
			t.Fatalf("script work entry kinds = %v, want assignment, attribute and run-now", kinds)
		}
		return true
	}
	f.reportRunner(t, f.mac)
	var payload protocol.ScriptWorkPayloadV1
	f.together(t, func(exec func(string, ...any)) {
		// Keep only this request busy during the first device poll.
		exec(`SELECT id FROM managed_script_run_requests WHERE id=$1 FOR UPDATE`, requestID)
		payload = f.next(t)
	})
	runNow := hasRunNow(payload)
	if runNow {
		t.Fatal("script work carries Run now while the request is locked")
	}
	// A busy or slow handoff can leave Run now pending for the next check-in.
	// Advance the fixture's signing minute without waiting or changing any deadline.
	for range 3 {
		if open := f.count(t, `SELECT count(*) FROM managed_script_run_requests
			WHERE id=$1 AND completed_at IS NULL AND expires_at > clock_timestamp()`, requestID); open != 1 {
			t.Fatal("the deferred Run now did not stay pending")
		}
		runNow = hasRunNow(f.next(t))
		if runNow {
			break
		}
	}
	if !runNow {
		t.Fatal("script work carries 2 entries: missing Run now")
	}
}

// Nobody has said who an attribute script without a user runs as, so it is
// never signed. Choosing the user is a change that publishes the next revision.
func TestAttributeScriptNeedsAUser(t *testing.T) {
	t.Parallel()
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	inventory := customattribute.NewService(f.h.ApplicationPool())
	service := ownerCustomAttributeServiceStub{create: func(expected uint64, definitions []customattribute.Definition) (customattribute.Definitions, error) {
		return inventory.Create(t.Context(), f.owner, expected, definitions)
	}}
	const definition = "33333333-3333-4333-8333-333333333333"
	publish := func(expected int, runAs string, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"expectedRevision":%d,"definitions":[{"definitionId":%q,"name":"Cycle count","valueType":"integer","script":{%s"interpreter":"zsh","body":"echo 17"}}]}`, expected, definition, runAs)
		if response := publishCustomAttributes(t, service, body); response.Code != want {
			t.Fatalf("publish %s = %d %s, want %d", runAs, response.Code, response.Body, want)
		}
	}
	stored := func(runAs string, revision uint64) {
		t.Helper()
		definitions, _, err := inventory.List(t.Context(), f.owner)
		if err != nil || len(definitions.Definitions) != 1 || definitions.Definitions[0].Script == nil || definitions.Definitions[0].Script.RunAs != runAs || definitions.Definitions[0].Script.Revision != revision {
			t.Fatalf("stored script = %+v, %v; want %q at revision %d", definitions.Definitions, err, runAs, revision)
		}
	}
	publish(0, "", http.StatusCreated)
	stored("", 1)
	f.send(t, http.MethodGet, agentScriptWorkPath, f.mac.token, nil, http.StatusNoContent)
	publish(1, `"runAs":"daemon-non-root",`, http.StatusBadRequest)
	publish(1, `"runAs":"root",`, http.StatusCreated)
	stored("root", 2)
	payload, _ := f.work(t, f.mac)
	if len(payload.Entries) != 1 || payload.Entries[0].RunAs != "root" || payload.Entries[0].Revision != 2 || payload.Entries[0].Attribute == nil || payload.Entries[0].Attribute.DefinitionID != definition {
		t.Fatalf("signed entries = %+v", payload.Entries)
	}
	publish(2, `"runAs":"signed-in-user",`, http.StatusCreated)
	stored("signed-in-user", 3)
	f.nextMinute(t)
	payload, _ = f.work(t, f.mac)
	if len(payload.Entries) != 1 || payload.Entries[0].RunAs != "signed-in-user" || payload.Entries[0].Revision != 3 {
		t.Fatalf("signed entries after a change of user = %+v", payload.Entries)
	}
}

// The schedule saved in Settings reaches every attribute script without its own
// interval, and publishes no new script revision.
func TestAttributeScriptsFollowTheSettingsSchedule(t *testing.T) {
	t.Parallel()
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	ctx, app := t.Context(), f.h.ApplicationPool()
	follows := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Follows Settings", ValueType: "integer", Script: &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo 17"}}
	own := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Own interval", ValueType: "integer", Script: &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo 17", IntervalSeconds: 3600}}
	attributes := customattribute.NewService(app)
	if _, err := attributes.Create(ctx, f.owner, 0, []customattribute.Definition{follows, own}); err != nil {
		t.Fatal(err)
	}
	signed := func(want uint64) (protocol.ScriptWorkPayloadV1, protocol.ScriptWorkEntryV1) {
		t.Helper()
		f.nextMinute(t)
		payload, _ := f.work(t, f.mac)
		var following protocol.ScriptWorkEntryV1
		for _, entry := range payload.Entries {
			if entry.Attribute == nil || entry.Schedule.IntervalSeconds == nil || entry.Revision != 1 {
				t.Fatalf("entry = %+v, want the first revision on a schedule", entry)
			}
			expected := uint64(3600)
			if entry.Attribute.DefinitionID == follows.DefinitionID {
				following, expected = entry, want
			}
			if *entry.Schedule.IntervalSeconds != expected {
				t.Fatalf("%s runs every %d seconds, want %d", entry.Attribute.DefinitionID, *entry.Schedule.IntervalSeconds, expected)
			}
		}
		if len(payload.Entries) != 2 || following.EntryID == "" {
			t.Fatalf("signed %d attribute scripts, want 2", len(payload.Entries))
		}
		return payload, following
	}
	before, entry := signed(uint64(runtimesettings.AttributeScriptIntervalSeconds.Default())) // #nosec G115 -- a positive manifest value.
	settings := runtimesettings.NewStore(app, runtimesettings.Shipped)
	if _, err := settings.Update(ctx, f.owner, runtimesettings.AttributeScriptIntervalSeconds.Key(), json.RawMessage("7200"), 0); err != nil {
		t.Fatal(err)
	}
	signed(7200)
	// A run under the schedule signed before the change still counts.
	value, valueType := json.RawMessage("17"), "integer"
	run := runOf(before, entry, 0)
	run.Attribute = &protocol.ScriptWorkRunAttributeV1{DefinitionID: follows.DefinitionID, ValueType: &valueType, Value: &value}
	f.report(t, f.mac, run, http.StatusOK)
	_, values, err := attributes.List(ctx, f.owner)
	if err != nil || len(values) != 1 || values[0].DefinitionID != follows.DefinitionID || values[0].Stale {
		t.Fatalf("a schedule change left %+v, want one current value: %v", values, err)
	}
}

// A policy signed before the switch may have started an administrator script.
// Its result is still taken once, and nothing is run again.
func TestAdministratorResultFromAnOlderPolicy(t *testing.T) {
	t.Parallel()
	f := newMountedReadinessPostgresFixture(t)
	ctx, pool := t.Context(), f.h.ApplicationPool()
	owner := seedBaselineOwnerSession(ctx, t, f.h, true)
	entry := seedOlderAdministratorScript(t, &f, owner.UserID)
	issued := issueOlderPolicy(t, &f, owner.UserID, &entry, 3700)
	exit := uint64(3)
	report := protocol.ManagedScriptResultV1{SchemaID: protocol.ManagedScriptResultV1SchemaID, InstanceID: f.instance.String(), DeviceID: f.device.String(), EffectiveRevision: 1, ScriptID: entry.ScriptID, ScriptRevision: 1,
		RunID: uuid.NewString(), Purpose: "admin", StartedAt: issued, DurationMilliseconds: 100, Outcome: protocol.ManagedScriptOutcomeV1{Kind: "exited", ExitCode: &exit},
		Stdout: &protocol.ManagedScriptStreamV1{MaskedText: "partial", Truncated: true}, Stderr: &protocol.ManagedScriptStreamV1{}}
	post := olderPolicyReporter(t, &f)
	for what, change := range map[string]func(*protocol.ManagedScriptResultV1){
		"another script":            func(r *protocol.ManagedScriptResultV1) { r.ScriptID = uuid.NewString() },
		"another revision":          func(r *protocol.ManagedScriptResultV1) { r.ScriptRevision++ },
		"another policy":            func(r *protocol.ManagedScriptResultV1) { r.EffectiveRevision++ },
		"a start before the policy": func(r *protocol.ManagedScriptResultV1) { r.StartedAt-- },
		"a start after the permit":  func(r *protocol.ManagedScriptResultV1) { r.StartedAt = entry.ExpiresAt },
	} {
		wrong := report
		change(&wrong)
		post(what, wrong, http.StatusBadRequest, "")
	}
	other := report
	other.DeviceID = uuid.NewString()
	post("another Mac", other, http.StatusUnauthorized, "")
	setPermitExpiry(t, &f, issued+1)
	post("a permit that differs from its signed entry", report, http.StatusBadRequest, "")
	setPermitExpiry(t, &f, entry.ExpiresAt)
	// A Mac whose clock runs ahead must keep its result and send it again.
	ahead := report
	ahead.StartedAt = entry.ExpiresAt - 1
	post("a start ahead of the server clock", ahead, http.StatusServiceUnavailable, "")
	// Since the switch the Mac has a newer policy, which carries no script.
	if _, err := pool.Exec(ctx, `UPDATE policy_device_heads SET highest_effective_revision=2 WHERE device_id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	// An Owner has changed the policy key too. The older policy was signed with the
	// key that is retiring now, and its result still counts.
	policykeytest.Replace(ctx, t, pool)
	post("the result", report, http.StatusOK, "committed")
	post("the same result", report, http.StatusOK, "replayed")
	changed := report
	changed.DurationMilliseconds++
	post("a changed result", changed, http.StatusConflict, "")
	again := report
	again.RunID = uuid.NewString()
	post("a second run", again, http.StatusBadRequest, "")

	runs, err := managedscript.NewService(pool).Runs(ctx, owner, managedscript.RunFilter{DeviceID: f.device.String(), FailedOnly: true})
	if err != nil || len(runs) != 1 || runs[0].RunID != report.RunID || runs[0].RunAs != nil || runs[0].Stdout == nil || runs[0].Stdout.Text != "partial" || !runs[0].Stdout.Truncated {
		t.Fatalf("history = %+v, %v", runs, err)
	}
	var queued int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM managed_script_run_requests`).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("a failure with no approval queued %d retries: %v", queued, err)
	}
}

func olderPolicyReporter(t *testing.T, f *mountedReadinessPostgresFixture) func(string, protocol.ManagedScriptResultV1, int, string) {
	t.Helper()
	return func(what string, result protocol.ManagedScriptResultV1, want int, status string) {
		t.Helper()
		raw, err := protocol.EncodeManagedScriptResultV1(result)
		if err != nil {
			t.Fatal(err)
		}
		request := newScriptReadinessFixtureRequest(http.MethodPost, string(raw))
		request.Header.Set("Authorization", "Bearer "+f.bearer)
		response := httptest.NewRecorder()
		f.handler.ServeHTTP(response, request)
		var reply struct{ Status string }
		if response.Code != want || (want == http.StatusOK && (json.Unmarshal(response.Body.Bytes(), &reply) != nil || reply.Status != status)) {
			t.Fatalf("%s = %d %q, want %d %q", what, response.Code, reply.Status, want, status)
		}
	}
}

func seedOlderAdministratorScript(t *testing.T, f *mountedReadinessPostgresFixture, owner string) protocol.ManagedScriptV3 {
	t.Helper()
	ctx := t.Context()
	entry := protocol.ManagedScriptV3{ScriptID: uuid.NewString(), ScriptRevision: 1, Interpreter: "zsh", Body: "false", Trigger: "assignment", Purpose: "admin", ExecutionContext: managedscript.ContextDaemonNonRoot,
		Schedule: protocol.ManagedScriptScheduleV1{Kind: "once"}, RunLimits: protocol.ManagedScriptRunLimitsV1{TimeoutMilliseconds: 10000, OutputBytesPerStream: 64}}
	entry.SourceID = entry.ScriptID
	tx, err := f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,'Older fixture',$2,now(),1)`,
		`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
			VALUES($1,1,'zsh','daemon-non-root','false','[]',10000,64,$2,now())`,
	} {
		if _, err := tx.Exec(ctx, statement, entry.ScriptID, owner); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return entry
}
