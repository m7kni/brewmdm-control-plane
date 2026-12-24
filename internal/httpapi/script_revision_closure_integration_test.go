package httpapi

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestScriptRevisionEndsRunNowButKeepsTheSignedResult(t *testing.T) {
	t.Parallel()
	f := newRootScriptFixture(t)
	f.reportRunner(t, f.mac)
	request := f.runScript(t, 1, http.StatusCreated)
	payload, entry := f.only(t, "run-now")
	if entry.EntryID != request.ID {
		t.Fatal("the signed entry does not identify the queued request")
	}
	f.revise(t)

	// Check both histories before another fetch can recheck the approval.
	paths := []string{f.path("/runs"), "/api/v1/devices/" + f.mac.id + "/script-runs"}
	type history struct {
		Items          []managedscript.RunView
		ClosedRequests []managedscript.ClosedRequest
	}
	for _, path := range paths {
		var page history
		f.ask(t, http.MethodGet, path, nil, http.StatusOK, &page)
		if len(page.Items) != 0 || len(page.ClosedRequests) != 1 {
			t.Fatalf("%s: revision should close the request without recording a result, got %+v", path, page)
		}
		got := page.ClosedRequests[0]
		if got.ID != request.ID || got.ScriptRevision != 1 || got.ClosedReason != "approval-ended" || got.ClosedAt.IsZero() {
			t.Fatalf("%s: wrong closure %+v", path, got)
		}
	}

	// The Mac already had the previous revision. Its result replaces the
	// withdrawal in history without reopening the request for delivery.
	result := runOf(payload, entry, 0)
	f.report(t, f.mac, result, http.StatusOK)
	if f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE id=$1 AND completed_at IS NOT NULL AND closed_reason='answered'`, request.ID) != 1 {
		t.Fatal("the reported request did not close as answered")
	}
	for _, path := range paths {
		var page history
		f.ask(t, http.MethodGet, path, nil, http.StatusOK, &page)
		if len(page.ClosedRequests) != 0 || len(page.Items) != 1 || page.Items[0].RunID != result.RunID || page.Items[0].ScriptRevision != 1 {
			t.Fatalf("%s: want one result for the original revision and no withdrawal, got %+v", path, page)
		}
	}
	f.none(t, "the previous revision was answered")
}

func TestScriptRevisionEndsPendingRetry(t *testing.T) {
	t.Parallel()
	f := newRootScriptFixture(t)
	f.reportRunner(t, f.mac)
	f.assign(t, 1, "once", 0, 1, http.StatusOK)
	payload, entry := f.only(t, "assignment")
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)
	_, retry := f.only(t, "retry")
	f.revise(t)
	if f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE id=$1 AND origin='retry' AND completed_at IS NOT NULL AND closed_reason='approval-ended'`, retry.EntryID) != 1 {
		t.Fatal("the new revision did not close the pending retry")
	}
	f.none(t, "a retry of the previous revision")
}

func TestAdministratorResultFromAnOlderPolicyAfterRevision(t *testing.T) {
	t.Parallel()
	f := newMountedReadinessPostgresFixture(t)
	ctx, pool := t.Context(), f.h.ApplicationPool()
	owner := seedBaselineOwnerSession(ctx, t, f.h, true)
	service := managedscript.NewService(pool)
	// The console no longer creates daemon scripts. Seed the request as
	// it existed when these scripts still travelled in policy.
	entry := seedOlderAdministratorScript(t, &f, owner.UserID)
	entry.ScriptID, entry.Trigger = uuid.NewString(), "run-now"
	if _, err := pool.Exec(ctx, `INSERT INTO managed_script_run_requests
		(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at)
		VALUES($1,$2,1,$3,'run-now',$4,now()-interval '2 hours',now()+interval '2 hours')`, entry.ScriptID, entry.SourceID, f.device, owner.UserID); err != nil {
		t.Fatal(err)
	}
	issued := issueOlderPolicy(t, &f, owner.UserID, &entry, 3700)
	next := managedscript.Draft{Interpreter: "zsh", Body: "true", ExecutionContext: managedscript.ContextRoot, TimeoutMilliseconds: 10000, OutputBytesPerStream: 64}
	if _, err := service.Revise(ctx, owner, entry.SourceID, next); err != nil {
		t.Fatal(err)
	}
	checkClosed := func(want string) {
		t.Helper()
		var reason string
		err := pool.QueryRow(ctx, `SELECT closed_reason FROM managed_script_run_requests WHERE id=$1 AND completed_at IS NOT NULL`, entry.ScriptID).Scan(&reason)
		if err != nil || reason != want {
			t.Fatalf("closure = %q, %v, want %q", reason, err, want)
		}
	}
	checkClosed("approval-ended")

	// The older result route must clear both closure fields together before
	// recording the attempt, then close the same request as answered.
	exit := uint64(0)
	report := protocol.ManagedScriptResultV1{SchemaID: protocol.ManagedScriptResultV1SchemaID, InstanceID: f.instance.String(), DeviceID: f.device.String(), EffectiveRevision: 1,
		ScriptID: entry.ScriptID, ScriptRevision: 1, RunID: uuid.NewString(), Purpose: "admin", StartedAt: issued, DurationMilliseconds: 100,
		Outcome: protocol.ManagedScriptOutcomeV1{Kind: "exited", ExitCode: &exit}, Stdout: &protocol.ManagedScriptStreamV1{}, Stderr: &protocol.ManagedScriptStreamV1{}}
	post := olderPolicyReporter(t, &f)
	post("late result", report, http.StatusOK, "committed")
	checkClosed("answered")
	post("same result", report, http.StatusOK, "replayed")
	checkClosed("answered")
	runs, err := service.Runs(ctx, owner, managedscript.RunFilter{ScriptID: entry.SourceID})
	if err != nil || len(runs) != 1 || runs[0].RunID != report.RunID || runs[0].ScriptRevision != 1 {
		t.Fatalf("want one run for the earlier revision, got %+v, %v", runs, err)
	}
}
