package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// scriptRequesterFixture lets signed-in people and agent credentials ask for runs
// over the console's routes, and Macs fetch their work over the device routes.
type scriptRequesterFixture struct {
	*rootScriptFixture
	people *scriptRoleFixture
	roles  *access.Service
	admin  scriptCaller // an Owner who manages the others
}

func newScriptRequesterFixture(t *testing.T) *scriptRequesterFixture {
	t.Helper()
	root := newRootScriptFixture(t)
	f := &scriptRequesterFixture{rootScriptFixture: root, people: newScriptRoleFixture(t, root.h), roles: access.NewService(root.h.ApplicationPool(), audit.NewPostgresAppender())}
	f.admin = f.people.person(authz.Owner)
	f.approve(t)
	// A slow runner must not decide what a fetch delivers or closes. Fetches get
	// the delivery fixture's longer check limit, from the first one that is made,
	// so a test that makes none is not asked to show a check.
	delivery := sync.OnceValue(func() func(context.Context) context.Context { return auth.NewDeliveryFixture(t) })
	f.pollContext = func(ctx context.Context) context.Context { return delivery()(ctx) }
	return f
}

func (f *scriptRequesterFixture) approve(t *testing.T) {
	t.Helper()
	f.ask(t, http.MethodPut, f.path("/assignments"), scriptRoleApproval(f.group, f.revision), http.StatusOK, nil)
}

// newMac enrols a Mac whose runner is ready.
func (f *scriptRequesterFixture) newMac(t *testing.T) workMac {
	t.Helper()
	mac := f.enrol(t)
	f.reportRunner(t, mac)
	return mac
}

// request asks for a run of one script on some Macs and returns the ID that the first Mac gets.
func (f *scriptRequesterFixture) request(t *testing.T, caller scriptCaller, script string, macs ...workMac) string {
	t.Helper()
	ids := make([]string, 0, len(macs))
	for _, mac := range macs {
		ids = append(ids, mac.id)
	}
	response := f.people.call(caller, http.MethodPost, scriptRoleLibrary+"/"+script+"/runs", scriptRoleRun(1, ids...))
	var reply struct{ Requests []managedscript.RunRequest }
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &reply) != nil || len(reply.Requests) != len(macs) {
		t.Fatalf("%s: Run now = %d %s", caller.name, response.Code, response.Body)
	}
	return reply.Requests[slices.IndexFunc(reply.Requests, func(item managedscript.RunRequest) bool { return item.DeviceID == macs[0].id })].ID
}

func (f *scriptRequesterFixture) role(t *testing.T, who scriptCaller, role authz.Role, groups ...string) {
	t.Helper()
	ctx := t.Context()
	tx, err := f.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	current, err := access.ReadAssignments(ctx, tx, who.session.UserID)
	if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
		t.Fatal(rollbackErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	scope := access.Scope{Kind: "fleet"}
	if groups != nil {
		scope = access.Scope{Kind: "groups", DeviceGroupIDs: groups}
	}
	if _, err := f.roles.SetAssignments(ctx, f.admin.session, who.session.UserID, access.AssignmentSet{
		ExpectedVersion: current.Version, Assignments: []access.RoleChoice{{Role: role, Scope: scope}},
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *scriptRequesterFixture) disable(t *testing.T, who scriptCaller) {
	t.Helper()
	if err := f.roles.ChangeLifecycle(t.Context(), f.admin.session, who.session.UserID, access.Disable); err != nil {
		t.Fatal(err)
	}
}

func (f *scriptRequesterFixture) revoke(t *testing.T, agent scriptCaller) {
	t.Helper()
	if err := f.people.tokens.Revoke(t.Context(), agent.session, agent.agent); err != nil {
		t.Fatal(err)
	}
}

// fresh fetches a document that may also hold work queued since the last one.
func (f *scriptRequesterFixture) fresh(t *testing.T, mac workMac) protocol.ScriptWorkPayloadV1 {
	t.Helper()
	f.nextMinute(t)
	payload, _ := f.work(t, mac)
	return payload
}

func (f *scriptRequesterFixture) wantWork(t *testing.T, why string, payload protocol.ScriptWorkPayloadV1, ids ...string) {
	t.Helper()
	if got := workIDs(payload); !slices.Equal(got, ids) {
		t.Fatalf("%s: the Mac gets %v, want %v", why, got, ids)
	}
}

func (f *scriptRequesterFixture) wantOpen(t *testing.T, why string, mac workMac, want int) {
	t.Helper()
	if open := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE device_id=$1 AND completed_at IS NULL`, mac.id); open != want {
		t.Fatalf("%s: %d requests are open, want %d", why, open, want)
	}
}

// A queued Run now reaches a Mac only while whoever asked could still ask for it.
// It ends at the Mac's next fetch, whether or not the Mac already has it, and a run
// that the Mac had started is still recorded.
func TestRunNowEndsWithItsRequestersRight(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	elsewhere := f.people.group(f.admin, "Other Macs")
	unapproved := f.people.want(http.StatusCreated, f.admin, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Nobody assigned this")).ID
	for _, test := range []struct {
		name, script string
		who          func() scriptCaller
		lose         func(*testing.T, scriptCaller)
	}{
		{"role changed", f.script, func() scriptCaller { return f.people.person(authz.Operator) }, func(t *testing.T, who scriptCaller) { f.role(t, who, authz.Auditor) }},
		{"account disabled", f.script, func() scriptCaller { return f.people.person(authz.Operator) }, f.disable},
		{"Mac left their scope", f.script, func() scriptCaller { return f.people.person(authz.Operator) }, func(t *testing.T, who scriptCaller) {
			f.role(t, who, authz.Operator, elsewhere)
		}},
		// An Admin's own approval ends with their right to approve.
		{"may no longer approve", unapproved, func() scriptCaller { return f.people.person(authz.Admin) }, func(t *testing.T, who scriptCaller) { f.role(t, who, authz.Operator) }},
		{"credential revoked", f.script, func() scriptCaller { return f.people.agentOf(f.people.person(authz.Owner)) }, f.revoke},
		// Issue #89 (07-credential-lifecycle.md): Owner -> Admin keeps the
		// agent credential with Admin's script rights; losing both Owner and
		// Admin ends the credential and its queued runs.
		{"credential's issuer demoted below Admin", f.script, func() scriptCaller { return f.people.agentOf(f.people.person(authz.Owner)) }, func(t *testing.T, who scriptCaller) { f.role(t, who, authz.Operator) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			mac, late, who := f.newMac(t), f.newMac(t), test.who()
			request := f.request(t, who, test.script, mac, late)
			held := f.fresh(t, mac)
			f.wantWork(t, "a run just asked for", held, request)
			test.lose(t, who)

			// The withdrawal does not wait for the next regular document.
			next, _ := f.work(t, mac)
			f.wantWork(t, "after the right ended", next)
			f.wantOpen(t, "after the right ended", mac, 0)
			f.send(t, http.MethodGet, agentScriptWorkPath, late.token, nil, http.StatusNoContent)
			f.wantOpen(t, "a Mac that never had the run", late, 0)

			f.report(t, mac, runOf(held, held.Entries[0], 0), http.StatusOK)
			if kept := f.count(t, `SELECT count(*) FROM script_work_runs WHERE device_id=$1 AND entry_id=$2`, mac.id, request); kept != 1 {
				t.Fatalf("%d runs are recorded, want the one that had started", kept)
			}
		})
	}
}

// Getting the right back does not revive a run that ended. Asking again does.
func TestRunNowThatEndedNeedsAskingAgain(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	mac, person := f.newMac(t), f.people.person(authz.Operator)
	first := f.request(t, person, f.script, mac)
	f.wantWork(t, "the first run", f.fresh(t, mac), first)
	f.role(t, person, authz.Auditor)
	f.wantWork(t, "without the right", f.fresh(t, mac))
	f.role(t, person, authz.Operator)
	f.wantWork(t, "with the right back", f.fresh(t, mac))
	if f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$1 AND data->>'operationId'=$2`, mac.id, first) != 1 {
		t.Fatal("missing script closure audit")
	}
	second := f.request(t, person, f.script, mac)
	if second == first {
		t.Fatal("asking again reused the run that ended")
	}
	f.wantWork(t, "asked again", f.fresh(t, mac), second)
}

// Several people can ask for one script on one Mac. The Mac gets it once, under one
// entry ID for as long as any of them may still ask, so that it cannot run twice.
func TestRunNowStaysWhileOneRequesterMayAsk(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)

	t.Run("the first loses the right after delivery", func(t *testing.T) {
		mac, first, second := f.newMac(t), f.people.person(authz.Operator), f.people.person(authz.Operator)
		request := f.request(t, first, f.script, mac)
		f.request(t, first, f.script, mac)
		f.wantOpen(t, "one person asking twice", mac, 1)
		f.wantWork(t, "one requester", f.fresh(t, mac), request)
		if joined := f.request(t, second, f.script, mac); joined != request {
			t.Fatalf("a second person got request %s, want the open one %s", joined, request)
		}
		f.role(t, first, authz.Auditor)
		held := f.fresh(t, mac)
		f.wantWork(t, "one of two may still ask", held, request)
		f.report(t, mac, runOf(held, held.Entries[0], 0), http.StatusOK)
		f.wantOpen(t, "after the run", mac, 0)
		f.wantWork(t, "after the run", f.fresh(t, mac))
	})
	t.Run("the first loses the right before delivery", func(t *testing.T) {
		mac, first, second := f.newMac(t), f.people.person(authz.Operator), f.people.person(authz.Operator)
		f.request(t, first, f.script, mac)
		f.request(t, second, f.script, mac)
		f.disable(t, first)
		if payload := f.fresh(t, mac); len(payload.Entries) != 1 || payload.Entries[0].ScriptID != f.script {
			t.Fatalf("the Mac gets %v, want the second person's run", workIDs(payload))
		}
	})
	t.Run("both lose the right", func(t *testing.T) {
		mac, first, second := f.newMac(t), f.people.person(authz.Operator), f.people.person(authz.Operator)
		request := f.request(t, first, f.script, mac)
		f.request(t, second, f.script, mac)
		f.wantWork(t, "two requesters", f.fresh(t, mac), request)
		f.role(t, first, authz.Auditor)
		f.disable(t, second)
		next, _ := f.work(t, mac)
		f.wantWork(t, "nobody may ask", next)
		f.wantOpen(t, "nobody may ask", mac, 0)
	})
	t.Run("an Owner asks in person as well as through a credential", func(t *testing.T) {
		mac, owner := f.newMac(t), f.people.person(authz.Owner)
		agent := f.people.agentOf(owner)
		request := f.request(t, agent, f.script, mac)
		f.request(t, owner, f.script, mac)
		f.wantWork(t, "the credential and its Owner", f.fresh(t, mac), request)
		f.revoke(t, agent)
		f.wantWork(t, "the Owner alone", f.fresh(t, mac), request)
	})
	// Ending the approval ends the Operator's part. The Admin's own approval keeps the
	// run that the Mac has.
	t.Run("the approval ends", func(t *testing.T) {
		mac, operator, admin := f.newMac(t), f.people.person(authz.Operator), f.people.person(authz.Admin)
		request := f.request(t, operator, f.script, mac)
		f.wantWork(t, "the Operator's run", f.fresh(t, mac), request)
		f.request(t, admin, f.script, mac)
		f.withdraw(t)
		t.Cleanup(func() { f.approve(t) })
		f.wantWork(t, "the Admin's own approval", f.fresh(t, mac), request)
		f.role(t, admin, authz.Operator)
		f.wantWork(t, "no approval left", f.fresh(t, mac))
		f.wantOpen(t, "no approval left", mac, 0)
	})
}

// Nobody stands behind an assignment or its retry, so the person who assigned the
// script can lose every right without stopping either.
func TestAssignedScriptOutlivesWhoeverAssignedIt(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	f.withdraw(t)
	f.reportRunner(t, f.mac)
	admin := f.people.person(authz.Admin)
	f.people.want(http.StatusOK, admin, http.MethodPut, f.path("/assignments"), map[string]any{"assignments": []managedscript.AssignmentInput{{
		ApprovedRevision: 1, GroupID: f.group, Frequency: "once", RetryCount: 1,
	}}})
	f.only(t, "assignment")
	f.disable(t, admin)
	payload, entry := f.only(t, "assignment")
	f.report(t, f.mac, runOf(payload, entry, 3), http.StatusOK)
	f.only(t, "retry")
	f.only(t, "retry")
}

func TestRunNowSharedIDBeforeFetch(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	mac, operator := f.newMac(t), f.people.person(authz.Operator)
	id := f.request(t, operator, f.script, mac)
	f.disable(t, operator)
	if joined := f.request(t, f.admin, f.script, mac); joined != id {
		t.Fatalf("the second caller got %s for shared run %s", joined, id)
	}
	held := f.fresh(t, mac)
	f.wantWork(t, "the first requester left before delivery", held, id)
	f.report(t, mac, runOf(held, held.Entries[0], 0), http.StatusOK)
	f.wantOpen(t, "after reporting the shared ID", mac, 0)
}

func TestRunNowLookupFailureIsolated(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	mac := f.newMac(t)
	agent := f.people.agentOf(f.people.person(authz.Owner))
	pending := f.request(t, agent, f.script, mac)
	other := f.people.want(http.StatusCreated, f.admin, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Independent run")).ID
	ready := f.request(t, f.admin, other, mac)

	f.exec(t, `REVOKE SELECT ON api_token_audit_events FROM brewmdm_app`)
	held := f.fresh(t, mac)
	f.wantWork(t, "only the independent request can be verified", held, ready)
	f.wantOpen(t, "the failed lookup can be retried", mac, 2)
	f.exec(t, `GRANT SELECT ON api_token_audit_events TO brewmdm_app`)
	f.report(t, mac, runOf(held, held.Entries[0], 0), http.StatusOK)
	f.wantWork(t, "after the lookup recovers", f.fresh(t, mac), pending)
}

func TestRunNowClosureUsesTheOriginalCredential(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	agent := f.people.agentOf(f.people.person(authz.Owner))
	mac, shared, approved := f.newMac(t), f.newMac(t), f.newMac(t)
	request := f.request(t, agent, f.script, mac, shared)
	f.request(t, agent, f.script, mac)
	f.wantOpen(t, "same credential twice", mac, 1)
	if f.count(t, `SELECT count(*) FROM managed_script_run_requests q JOIN api_token_audit_events e ON e.id=q.agent_use_id
		WHERE q.id=$1 AND e.actor_token_id=$2 AND e.operation='use'`, request, agent.agent) != 1 {
		t.Fatal("Run now did not retain the credential use")
	}
	// Simulate one older writer after the migration. The audit event is
	// the only credential reference until that writer is replaced.
	if tag, err := f.h.AdminPool().Exec(t.Context(), `UPDATE managed_script_run_requests SET agent_use_id=NULL WHERE id=$1`, request); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("previous writer: %v, %v", tag, err)
	}
	f.request(t, agent, f.script, mac)
	f.wantOpen(t, "same credential after upgrade", mac, 1)
	f.request(t, f.admin, f.script, shared)
	f.request(t, f.people.person(authz.Operator), f.script, approved)
	f.wantWork(t, "before revocation", f.fresh(t, mac), request)
	f.revoke(t, agent)
	f.wantWork(t, "revoked credential", f.fresh(t, mac))
	held := f.fresh(t, shared)
	if len(held.Entries) != 1 {
		t.Fatal("the other requester lost the run")
	}
	f.withdraw(t)
	var page struct {
		ClosedRequests []struct{ DeviceID, ClosedReason string }
	}
	f.ask(t, http.MethodGet, f.path("/runs"), nil, http.StatusOK, &page)
	if len(page.ClosedRequests) != 2 {
		t.Fatalf("withdrawals with one shared run still open = %+v", page)
	}
	got := map[string]string{}
	for _, row := range page.ClosedRequests {
		got[row.DeviceID] = row.ClosedReason
	}
	if got[mac.id] != "requester-ended" || got[approved.id] != "approval-ended" {
		t.Fatalf("withdrawals = %v", got)
	}
	f.report(t, shared, runOf(held, held.Entries[0], 0), http.StatusOK)
	if f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE device_id=$1 AND closed_reason='answered'`, shared.id) != 1 {
		t.Fatal("the shared run was not answered")
	}
}

// A Mac can report a run that it started before the request was withdrawn. The
// result then stands in run history, so the run is no longer a withdrawal.
func TestRunNowAnsweredAfterItsWithdrawal(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	agent := f.people.agentOf(f.people.person(authz.Owner))
	mac := f.newMac(t)
	f.request(t, agent, f.script, mac)
	held := f.fresh(t, mac)
	if len(held.Entries) != 1 {
		t.Fatalf("the Mac has %d runs, want 1", len(held.Entries))
	}
	withdrawals := func() int {
		var page struct{ ClosedRequests []struct{ DeviceID string } }
		f.ask(t, http.MethodGet, f.path("/runs"), nil, http.StatusOK, &page)
		return len(page.ClosedRequests)
	}
	f.revoke(t, agent)
	f.wantWork(t, "revoked credential", f.fresh(t, mac))
	if got := withdrawals(); got != 1 {
		t.Fatalf("withdrawals before the answer = %d, want 1", got)
	}
	f.report(t, mac, runOf(held, held.Entries[0], 0), http.StatusOK)
	if got := withdrawals(); got != 0 {
		t.Fatalf("withdrawals after the answer = %d, want 0", got)
	}
}
