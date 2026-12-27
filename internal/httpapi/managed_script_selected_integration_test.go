package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
)

func (f *scriptRequesterFixture) selectedScriptCaller(t *testing.T, issuer scriptCaller, run bool, groups ...string) scriptCaller {
	t.Helper()
	scope := &apitoken.ActionScope{Kind: "fleet"}
	if groups != nil {
		scope = &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: groups}
	}
	actions := []string{"fleet:read", "scripts:read"}
	if run {
		actions = append(actions, "scripts:run")
	}
	minted, err := f.people.tokens.Mint(t.Context(), issuer.session, apitoken.MintInput{Name: "Script reader", Actions: actions, Scope: scope, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return scriptCaller{name: "selected script token", session: issuer.session, bearer: minted.Secret, agent: minted.Token.ID}
}

func (f *scriptRequesterFixture) emptyScriptGroup(t *testing.T, group string) {
	t.Helper()
	f.together(t, func(exec func(string, ...any)) {
		exec(`INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at)
			SELECT id,2,1,name,sha256(uuid_send(id)),created_by_user_id,clock_timestamp() FROM device_groups WHERE id=$1`, group)
		exec(`UPDATE device_groups SET current_revision=2,updated_at=clock_timestamp() WHERE id=$1`, group)
		exec(`SELECT end_device_group_memberships($1,2,NULL,NULL)`, group)
	})
}

func TestSelectedScriptReadsAndRunOverHTTP(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	mac := f.newMac(t)
	office := f.people.group(f.admin, "Office", mac.id)
	runner := f.selectedScriptCaller(t, f.admin, true, office)
	sibling := f.selectedScriptCaller(t, f.admin, true)
	reader := f.selectedScriptCaller(t, f.admin, false, office)
	draft := f.people.want(http.StatusCreated, f.admin, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Draft")).ID
	for _, caller := range []scriptCaller{runner, sibling, reader} {
		list := f.people.want(http.StatusOK, caller, http.MethodGet, scriptRoleLibrary, nil)
		if len(list.Items) != 1 || list.Items[0].ID != f.script || !list.Items[0].LatestRevisionApproved {
			t.Fatalf("unexpected visible library: %+v", list.Items)
		}
		detail := f.people.want(http.StatusOK, caller, http.MethodGet, f.path(""), nil)
		if detail.ID != f.script || len(detail.Revisions) != 1 || detail.Revisions[0].Body != "" {
			t.Fatal("expected only the approved revision without its body")
		}
		f.people.want(http.StatusNotFound, caller, http.MethodGet, scriptRoleLibrary+"/"+draft, nil)
	}
	f.people.want(http.StatusNotFound, sibling, http.MethodPost, scriptRoleLibrary+"/"+draft+"/runs", scriptRoleRun(1, mac.id))
	f.people.want(http.StatusForbidden, runner, http.MethodPost, f.path("/runs"), scriptRoleRun(1, mac.id, f.mac.id))
	f.people.want(http.StatusForbidden, reader, http.MethodPost, f.path("/runs"), scriptRoleRun(1, mac.id))
	f.wantOpen(t, "refused writes", mac, 0)
	// The approval belongs to a different group. A personal request shares
	// the entry ID but must not count as this credential's request.
	id := f.request(t, f.admin, f.script, mac)
	if got := f.request(t, runner, f.script, mac); got != id {
		t.Fatal("expected one shared library run")
	}
	f.request(t, runner, f.script, mac)
	f.wantOpen(t, "one personal and one selected request", mac, 2)
	held := f.fresh(t, mac)
	f.wantWork(t, "approved outside the token's target group", held, id)
	if decisions := f.count(t, `SELECT count(*) FROM managed_script_run_requests q
		JOIN api_token_audit_events u ON u.id=q.agent_use_id
		JOIN audit_events e ON e.subject_id=q.id AND e.event_type='access.delivery.decision'
		JOIN managed_script_assignments a ON a.id::text=e.data->>'approval'
		WHERE u.actor_token_id=$1 AND e.data->>'tokenUse'=u.id::text AND e.data->>'target'=$2
		  AND e.data->>'reason'='allowed' AND a.group_id=$3`, runner.agent, mac.id, f.group); decisions != 2 {
		t.Fatalf("got %d matching decisions, want queue and handoff for the original token use", decisions)
	}
	run := runOf(held, held.Entries[0], 1)
	f.report(t, mac, run, http.StatusOK)
	checkResults := func(caller scriptCaller, want int) {
		t.Helper()
		resp := f.people.call(caller, http.MethodGet, f.path("/runs"), nil)
		var history struct{ Items []managedscript.RunView }
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &history) != nil || len(history.Items) != want {
			t.Fatalf("history = %d with %d rows, want %d", resp.Code, len(history.Items), want)
		}
		if want == 1 && (history.Items[0].RunID != run.RunID || !history.Items[0].Failed || history.Items[0].DeviceID != mac.id) {
			t.Fatal("wrong run returned")
		}
		resp = f.people.call(caller, http.MethodGet, f.path(""), nil)
		var script managedscript.Script
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &script) != nil || script.Runs != want || script.FailedRuns != want || script.Assignments != 0 || len(script.AssignmentList) != 0 {
			t.Fatal("script counts or assignments exceed selected access")
		}
	}
	checkResults(runner, 1)
	checkResults(sibling, 0)
	f.emptyScriptGroup(t, office)
	checkResults(runner, 0)
	f.people.want(http.StatusNotFound, runner, http.MethodGet, "/api/v1/devices/"+mac.id+"/script-runs", nil)
}

func TestNotStartedLibraryRequestExpiresForSelectedToken(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	mac := f.newMac(t)
	runner := f.selectedScriptCaller(t, f.admin, true)
	sibling := f.selectedScriptCaller(t, f.admin, true)
	id := f.request(t, f.admin, f.script, mac)
	if f.request(t, runner, f.script, mac) != id {
		t.Fatal("expected a shared request")
	}
	payload := f.fresh(t, mac)
	run := unstartedRun(payload, workEntry(t, payload, id))
	f.expireScriptRequests(t, mac)
	f.report(t, mac, run, http.StatusOK)
	if got := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE device_id=$1 AND completed_at IS NOT NULL AND closed_reason='expired'`, mac.id); got != 2 {
		t.Fatalf("expired request rows = %d, want 2", got)
	}
	for _, path := range []string{f.path("/runs"), "/api/v1/devices/" + mac.id + "/script-runs"} {
		for _, caller := range []scriptCaller{runner, sibling} {
			resp := f.people.call(caller, http.MethodGet, path, nil)
			var history struct{ Items []managedscript.RunView }
			if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &history) != nil {
				t.Fatalf("run history = %d %s", resp.Code, resp.Body)
			}
			if caller.agent == runner.agent {
				if len(history.Items) != 1 || history.Items[0].RunID != run.RunID || history.Items[0].Outcome != "not-started" {
					t.Fatalf("missing expired request result: %+v", history.Items)
				}
			} else if len(history.Items) != 0 {
				t.Fatal("another token of the same issuer saw the result")
			}
		}
	}
}

func TestSelectedScriptRechecksPendingAndCachedWork(t *testing.T) {
	t.Parallel()
	for _, loss := range []string{"membership", "last group", "issuer", "approval", "approval at handoff"} {
		t.Run(loss, func(t *testing.T) {
			f := newScriptRequesterFixture(t)
			f.pollContext = auth.NewDeliveryFixture(t)
			mac, late := f.newMac(t), f.newMac(t)
			issuer := f.people.person(authz.Admin)
			office := f.people.group(f.admin, "Office", mac.id, late.id)
			var groups []string
			if loss != "approval" && loss != "approval at handoff" {
				groups = []string{office}
			}
			caller := f.selectedScriptCaller(t, issuer, true, groups...)
			id := f.request(t, caller, f.script, mac, late)
			f.wantWork(t, "first delivery", f.fresh(t, mac), id)
			switch loss {
			case "membership":
				f.emptyScriptGroup(t, office)
			case "last group":
				f.exec(t, `SELECT fleet_config_delete_resource('group',$1)`, office)
			case "issuer":
				f.role(t, issuer, authz.Operator)
			case "approval":
				f.withdraw(t)
				f.wantOpen(t, "withdrawal before fetch", mac, 0)
			case "approval at handoff":
				// Simulate loss without the console's eager closure so both fetches
				// must rule out a one-off approval by the issuer independently.
				f.exec(t, `UPDATE managed_script_assignments SET removed_at=clock_timestamp() WHERE script_id=$1 AND removed_at IS NULL`, f.script)
			}
			cached, _ := f.work(t, mac)
			f.wantWork(t, "after loss of "+loss, cached)
			f.send(t, http.MethodGet, agentScriptWorkPath, late.token, nil, http.StatusNoContent)
			f.wantOpen(t, "cached delivery", mac, 0)
			f.wantOpen(t, "pending delivery", late, 0)
		})
	}
}
