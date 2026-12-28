package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func (f *scriptRequesterFixture) schedule(t *testing.T, caller scriptCaller, script string, startsAt time.Time, macs ...workMac) []managedscript.RunRequest {
	t.Helper()
	ids := make([]string, 0, len(macs))
	for _, mac := range macs {
		ids = append(ids, mac.id)
	}
	body := map[string]any{
		"deviceIds":        ids,
		"approvedRevision": 1,
		"startsAt":         startsAt.UTC().Format(time.RFC3339Nano),
	}
	response := f.people.call(caller, http.MethodPost, scriptRoleLibrary+"/"+script+"/runs", body)
	var reply struct{ Requests []managedscript.RunRequest }
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &reply) != nil || len(reply.Requests) != len(macs) {
		t.Fatalf("%s: schedule = %d %s", caller.name, response.Code, response.Body)
	}
	return reply.Requests
}

func (f *scriptRequesterFixture) scheduledList(t *testing.T, caller scriptCaller, script, query string) []managedscript.ScheduledRun {
	t.Helper()
	response := f.people.call(caller, http.MethodGet, scriptRoleLibrary+"/"+script+"/scheduled-runs"+query, nil)
	var reply struct{ Items []managedscript.ScheduledRun }
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &reply) != nil {
		t.Fatalf("%s: scheduled-runs%s = %d %s", caller.name, query, response.Code, response.Body)
	}
	return reply.Items
}

func (f *scriptRequesterFixture) dbNow(t *testing.T) time.Time {
	t.Helper()
	var now time.Time
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatalf("read database clock: %v", err)
	}
	return now.UTC()
}

func TestScheduledScriptRunTimingAndExpiry(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	f.pollContext = auth.NewDeliveryFixture(t)
	mac := f.newMac(t)
	operator := f.people.person(authz.Operator)

	// Reject past and equal timestamps, including sub-microsecond values that
	// round to <= database now.
	now := f.dbNow(t)
	for name, candidate := range map[string]time.Time{
		"past":                now.Add(-time.Minute),
		"now":                 now,
		"sub-microsecond now": now.Truncate(time.Microsecond).Add(200 * time.Nanosecond),
	} {
		resp := f.people.call(operator, http.MethodPost, f.path("/runs"), map[string]any{
			"deviceIds":        []string{mac.id},
			"approvedRevision": 1,
			"startsAt":         candidate.UTC().Format(time.RFC3339Nano),
		})
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("%s startsAt = %d %s, want 400", name, resp.Code, resp.Body)
		}
	}

	startsAt := now.Add(2 * time.Hour).Truncate(time.Second)
	reqs := f.schedule(t, operator, f.script, startsAt, mac)
	req := reqs[0]
	if req.StartsAt == nil || !req.StartsAt.Equal(startsAt) {
		t.Fatalf("startsAt = %v, want %v", req.StartsAt, startsAt)
	}
	wantWindow := time.Duration(managedscript.Limits().RunNowWindowSeconds) * time.Second
	if got := req.ExpiresAt.Sub(startsAt); got != wantWindow {
		t.Fatalf("expiry window = %v, want %v from startsAt", got, wantWindow)
	}
	var requestedAt, storedStartsAt, storedExpiresAt time.Time
	if err := f.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT requested_at, starts_at, expires_at FROM managed_script_run_requests WHERE id=$1`, req.ID).
		Scan(&requestedAt, &storedStartsAt, &storedExpiresAt); err != nil {
		t.Fatal(err)
	}
	if !requestedAt.Before(storedStartsAt) || !storedStartsAt.Equal(startsAt) || storedExpiresAt.Sub(storedStartsAt) != wantWindow {
		t.Fatalf("stored times requested=%v starts=%v expires=%v", requestedAt, storedStartsAt, storedExpiresAt)
	}

	// No early delivery: fetching before starts_at delivers nothing and leaves
	// the scheduled request open and visible.
	f.send(t, http.MethodGet, agentScriptWorkPath, mac.token, nil, http.StatusNoContent)
	f.wantOpen(t, "before starts_at", mac, 1)
	pending := f.scheduledList(t, operator, f.script, "")
	if len(pending) != 1 || pending[0].ID != req.ID || !pending[0].StartsAt.Equal(startsAt) {
		t.Fatalf("pending before starts_at = %+v, want %s", pending, req.ID)
	}

	// Move timestamps back so requested_at < starts_at <= now < expires_at while
	// preserving expires_at = starts_at + RunNowWindowSeconds.
	dueStart := f.dbNow(t).Add(-time.Minute).Truncate(time.Second)
	dueRequested := dueStart.Add(-time.Hour)
	dueExpires := dueStart.Add(wantWindow)
	f.exec(t, `UPDATE managed_script_run_requests SET requested_at=$2, starts_at=$3, expires_at=$4 WHERE id=$1`,
		req.ID, dueRequested, dueStart, dueExpires)

	held := f.fresh(t, mac)
	f.wantWork(t, "after starts_at", held, req.ID)
	wantNotAfter := dueExpires.UnixMilli()
	if len(held.Entries) != 1 || wantNotAfter < 0 || held.Entries[0].NotAfter > uint64(wantNotAfter) {
		t.Fatalf("delivered entry NotAfter = %d, want <= %d", held.Entries[0].NotAfter, wantNotAfter)
	}

	// Once handed out, it leaves pending scheduled runs and cannot be cancelled.
	if afterHandoff := f.scheduledList(t, operator, f.script, ""); len(afterHandoff) != 0 {
		t.Fatalf("pending after handoff = %+v, want empty", afterHandoff)
	}
	if cancelAfter := f.people.call(operator, http.MethodPost, f.path("/scheduled-runs/"+req.ID+"/cancel"), map[string]any{}); cancelAfter.Code != http.StatusConflict {
		t.Fatalf("cancel after handoff = %d, want 409", cancelAfter.Code)
	}

	// Answering settles the scheduled request.
	f.report(t, mac, runOf(held, held.Entries[0], 0), http.StatusOK)
	f.wantOpen(t, "after report", mac, 0)

	// A scheduled run whose expiry window passes before delivery closes as
	// expired and cannot be delivered or cancelled.
	lateMac := f.newMac(t)
	expiredReq := f.schedule(t, operator, f.script, f.dbNow(t).Add(2*time.Hour), lateMac)[0]
	pastEnd := f.dbNow(t).Add(-time.Minute).Truncate(time.Second)
	pastStart := pastEnd.Add(-wantWindow)
	f.exec(t, `UPDATE managed_script_run_requests SET requested_at=$2, starts_at=$3, expires_at=$4 WHERE id=$1`,
		expiredReq.ID, pastStart.Add(-time.Hour), pastStart, pastEnd)
	if resp := f.people.call(operator, http.MethodPost, f.path("/scheduled-runs/"+expiredReq.ID+"/cancel"), map[string]any{}); resp.Code != http.StatusConflict {
		t.Fatalf("cancel expired = %d, want 409", resp.Code)
	}
	f.send(t, http.MethodGet, agentScriptWorkPath, lateMac.token, nil, http.StatusNoContent)
	f.wantOpen(t, "after expiry fetch", lateMac, 0)
	var closedReason string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1`, expiredReq.ID).Scan(&closedReason); err != nil || closedReason != "expired" {
		t.Fatalf("expired closed_reason = %q (%v), want expired", closedReason, err)
	}
	resp := f.people.call(operator, http.MethodGet, f.path("/runs"), nil)
	var history struct{ ClosedRequests []managedscript.ClosedRequest }
	if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &history) != nil || !slices.ContainsFunc(history.ClosedRequests, func(c managedscript.ClosedRequest) bool {
		return c.ID == expiredReq.ID && c.ClosedReason == "expired"
	}) {
		t.Fatalf("expired request missing from history: %d %s", resp.Code, resp.Body)
	}
}

func TestScheduledScriptRunModifiedAuthorityBeforeStart(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	f.pollContext = auth.NewDeliveryFixture(t)
	elsewhere := f.people.group(f.admin, "Other Macs")

	// Unapproved scripts accept a personal scripts.manage approval only for
	// fleet-wide managers, never Operators or selected tokens.
	unapproved := f.people.want(http.StatusCreated, f.admin, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Unapproved scheduled")).ID
	checkMac := f.newMac(t)
	op := f.people.person(authz.Operator)
	sel := f.selectedScriptCaller(t, f.admin, true)
	future := f.dbNow(t).Add(2 * time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		caller scriptCaller
		want   int
	}{
		{op, http.StatusForbidden},
		{sel, http.StatusNotFound},
	} {
		resp := f.people.call(tc.caller, http.MethodPost, scriptRoleLibrary+"/"+unapproved+"/runs", map[string]any{
			"deviceIds": []string{checkMac.id}, "approvedRevision": 1, "startsAt": future.Format(time.RFC3339Nano),
		})
		if resp.Code != tc.want {
			t.Fatalf("%s on unapproved = %d, want %d", tc.caller.name, resp.Code, tc.want)
		}
	}

	type scenario struct {
		name        string
		script      func(*testing.T) string
		who         func(*testing.T, workMac) scriptCaller
		modify      func(*testing.T, scriptCaller, string, workMac)
		wantReason  string
		closedEager bool
	}

	cases := []scenario{
		{
			name:       "role demoted",
			script:     func(*testing.T) string { return f.script },
			who:        func(*testing.T, workMac) scriptCaller { return f.people.person(authz.Operator) },
			modify:     func(t *testing.T, who scriptCaller, _ string, _ workMac) { f.role(t, who, authz.Auditor) },
			wantReason: "requester-ended",
		},
		{
			name:       "account disabled",
			script:     func(*testing.T) string { return f.script },
			who:        func(*testing.T, workMac) scriptCaller { return f.people.person(authz.Operator) },
			modify:     func(t *testing.T, who scriptCaller, _ string, _ workMac) { f.disable(t, who) },
			wantReason: "requester-ended",
		},
		{
			name:       "mac left scope",
			script:     func(*testing.T) string { return f.script },
			who:        func(*testing.T, workMac) scriptCaller { return f.people.person(authz.Operator) },
			modify:     func(t *testing.T, who scriptCaller, _ string, _ workMac) { f.role(t, who, authz.Operator, elsewhere) },
			wantReason: "scope-ended",
		},
		{
			name:       "personal manage approval demoted",
			script:     func(*testing.T) string { return unapproved },
			who:        func(*testing.T, workMac) scriptCaller { return f.people.person(authz.Admin) },
			modify:     func(t *testing.T, who scriptCaller, _ string, _ workMac) { f.role(t, who, authz.Operator) },
			wantReason: "approval-ended",
		},
		{
			name:       "agent credential revoked",
			script:     func(*testing.T) string { return f.script },
			who:        func(*testing.T, workMac) scriptCaller { return f.people.agentOf(f.people.person(authz.Owner)) },
			modify:     func(t *testing.T, who scriptCaller, _ string, _ workMac) { f.revoke(t, who) },
			wantReason: "requester-ended",
		},
		{
			name:   "selected token group emptied",
			script: func(*testing.T) string { return f.script },
			who: func(t *testing.T, mac workMac) scriptCaller {
				g := f.people.group(f.admin, "Temp-"+mac.id[:8], mac.id)
				return f.selectedScriptCaller(t, f.admin, true, g)
			},
			modify: func(t *testing.T, _ scriptCaller, _ string, mac workMac) {
				var g string
				if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT id::text FROM device_groups WHERE name=$1`, "Temp-"+mac.id[:8]).Scan(&g); err != nil {
					t.Fatal(err)
				}
				f.emptyScriptGroup(t, g)
			},
			wantReason: "scope-ended",
		},
		{
			name: "approval removed before start",
			script: func(*testing.T) string {
				s := f.people.want(http.StatusCreated, f.admin, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Approval removed")).ID
				f.people.want(http.StatusOK, f.admin, http.MethodPut, scriptRoleLibrary+"/"+s+"/assignments", scriptRoleApproval(f.group, 1))
				return s
			},
			who: func(*testing.T, workMac) scriptCaller { return f.people.person(authz.Operator) },
			modify: func(t *testing.T, _ scriptCaller, script string, _ workMac) {
				// Simulate approval loss directly so handoff recheck must catch it.
				f.exec(t, `UPDATE managed_script_assignments SET removed_at=clock_timestamp() WHERE script_id=$1 AND removed_at IS NULL`, script)
			},
			wantReason: "approval-ended",
		},
		{
			name: "new revision published",
			script: func(*testing.T) string {
				s := f.people.want(http.StatusCreated, f.admin, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Revised before start")).ID
				f.people.want(http.StatusOK, f.admin, http.MethodPut, scriptRoleLibrary+"/"+s+"/assignments", scriptRoleApproval(f.group, 1))
				return s
			},
			who: func(*testing.T, workMac) scriptCaller { return f.people.person(authz.Operator) },
			modify: func(_ *testing.T, _ scriptCaller, script string, _ workMac) {
				f.people.want(http.StatusCreated, f.admin, http.MethodPost, scriptRoleLibrary+"/"+script+"/revisions", scriptRoleDraft())
			},
			wantReason:  "approval-ended",
			closedEager: true,
		},
		{
			name: "script archived",
			script: func(*testing.T) string {
				s := f.people.want(http.StatusCreated, f.admin, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Archived before start")).ID
				f.people.want(http.StatusOK, f.admin, http.MethodPut, scriptRoleLibrary+"/"+s+"/assignments", scriptRoleApproval(f.group, 1))
				return s
			},
			who: func(*testing.T, workMac) scriptCaller { return f.people.person(authz.Operator) },
			modify: func(t *testing.T, _ scriptCaller, script string, _ workMac) {
				resp := f.people.call(f.admin, http.MethodPost, scriptRoleLibrary+"/"+script+"/archive", map[string]any{})
				if resp.Code != http.StatusNoContent {
					t.Fatalf("archive = %d", resp.Code)
				}
			},
			wantReason:  "archived",
			closedEager: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mac := f.newMac(t)
			script := tc.script(t)
			who := tc.who(t, mac)
			req := f.schedule(t, who, script, f.dbNow(t).Add(2*time.Hour).Truncate(time.Second), mac)[0]
			tc.modify(t, who, script, mac)

			// Before starts_at, a fetch must never deliver the request (and for
			// non-eager authority changes, leaves it untouched until starts_at).
			f.send(t, http.MethodGet, agentScriptWorkPath, mac.token, nil, http.StatusNoContent)
			if !tc.closedEager {
				f.wantOpen(t, "still future before starts_at", mac, 1)
			}

			// Move starts_at into the past so handoff rechecks and closes it.
			dueStart := f.dbNow(t).Add(-time.Minute).Truncate(time.Second)
			dueExpires := dueStart.Add(time.Duration(managedscript.Limits().RunNowWindowSeconds) * time.Second)
			f.exec(t, `UPDATE managed_script_run_requests SET requested_at=$2, starts_at=$3, expires_at=$4 WHERE id=$1`,
				req.ID, dueStart.Add(-time.Hour), dueStart, dueExpires)
			f.send(t, http.MethodGet, agentScriptWorkPath, mac.token, nil, http.StatusNoContent)
			f.wantOpen(t, "closed after starts_at", mac, 0)
			var reason string
			if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1`, req.ID).Scan(&reason); err != nil || reason != tc.wantReason {
				t.Fatalf("closed_reason = %q (%v), want %q", reason, err, tc.wantReason)
			}
		})
	}

	// The machine's speed must not decide whether the first due fetch closes it.
	t.Run("selected token group emptied, slow check", func(t *testing.T) {
		mac, id := f.dueAfterGroupEmptied(t)
		f.duringSlowAuthorityCheck(t, func() {
			f.send(t, http.MethodGet, agentScriptWorkPath, mac.token, nil, http.StatusNoContent)
		})
		f.wantOpen(t, "closed after starts_at", mac, 0)
		f.wantClosed(t, id, "scope-ended")
	})
}

// Every authority check has a short time limit in production. A check that runs
// out of time delivers nothing and leaves the request open, so the Mac's next
// fetch is what closes it.
func TestScheduledScriptRunSlowCheckClosesAtNextFetch(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	mac, id := f.dueAfterGroupEmptied(t)

	f.duringSlowAuthorityCheck(t, func() {
		f.send(t, http.MethodGet, agentScriptWorkPath, mac.token, nil, http.StatusNoContent)
	})
	f.wantOpen(t, "after a check that ran out of time", mac, 1)

	f.pollContext = auth.NewDeliveryFixture(t)
	f.send(t, http.MethodGet, agentScriptWorkPath, mac.token, nil, http.StatusNoContent)
	f.wantClosed(t, id, "scope-ended")
}

// dueAfterGroupEmptied schedules a run with a token limited to one group, takes
// the Mac out of that group and makes the run due.
func (f *scriptRequesterFixture) dueAfterGroupEmptied(t *testing.T) (workMac, string) {
	t.Helper()
	mac := f.newMac(t)
	group := f.people.group(f.admin, "Emptied-"+mac.id[:8], mac.id)
	caller := f.selectedScriptCaller(t, f.admin, true, group)
	id := f.schedule(t, caller, f.script, f.dbNow(t).Add(2*time.Hour).Truncate(time.Second), mac)[0].ID
	f.emptyScriptGroup(t, group)
	start := f.dbNow(t).Add(-time.Minute).Truncate(time.Second)
	f.exec(t, `UPDATE managed_script_run_requests SET requested_at=$2, starts_at=$3, expires_at=$4 WHERE id=$1`,
		id, start.Add(-time.Hour), start, start.Add(time.Duration(managedscript.Limits().RunNowWindowSeconds)*time.Second))
	return mac, id
}

func (f *scriptRequesterFixture) wantClosed(t *testing.T, id, want string) {
	t.Helper()
	var reason string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1`, id).Scan(&reason); err != nil || reason != want {
		t.Fatalf("closed_reason = %q (%v), want %q", reason, err, want)
	}
}

// duringSlowAuthorityCheck makes the token check inside fetch wait on a table
// lock for longer than the production limit, whatever the speed of the machine.
// It fails if fetch never waited.
func (f *scriptRequesterFixture) duringSlowAuthorityCheck(t *testing.T, fetch func()) {
	t.Helper()
	const stall = 250 * time.Millisecond // Over the 100 ms production limit, well under the fixture's 2 s.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	holder, err := f.h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, `LOCK TABLE access_token_groups IN ACCESS EXCLUSIVE MODE`); err != nil {
		_ = holder.Rollback(context.WithoutCancel(ctx))
		t.Fatal(err)
	}
	released := make(chan error, 1)
	go func() {
		// Always release the lock, so a failure here cannot leave fetch waiting.
		defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
		for waiting := false; !waiting; {
			if err := holder.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted
				AND relation='access_token_groups'::regclass
				AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`).Scan(&waiting); err != nil {
				released <- err
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(stall)
		released <- holder.Rollback(ctx)
	}()
	fetch()
	select {
	case err = <-released:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		t.Fatalf("the fetch did not wait on the token check: %v", err)
	}
}

func TestScheduledScriptRunReadAndCancelAndFetchRace(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	macA, macB, macC := f.newMac(t), f.newMac(t), f.newMac(t)
	groupAB := f.people.group(f.admin, "Office AB", macA.id, macB.id)
	scopedOp := f.people.person(authz.Operator)
	f.role(t, scopedOp, authz.Operator, groupAB)
	fleetOp := f.people.person(authz.Operator)

	now := f.dbNow(t)
	startFirst := now.Add(time.Hour).Truncate(time.Second)
	startSecond := now.Add(2 * time.Hour).Truncate(time.Second)
	reqsFirst := f.schedule(t, fleetOp, f.script, startFirst, macA, macB, macC)
	reqSecond := f.schedule(t, fleetOp, f.script, startSecond, macA)[0]

	// Scoped read hides macC (outside Office AB) and orders starts_at, id.
	scopedItems := f.scheduledList(t, scopedOp, f.script, "")
	if len(scopedItems) != 3 {
		t.Fatalf("scoped scheduled runs = %d, want 3 (2 on macA/macB at startFirst + 1 at startSecond)", len(scopedItems))
	}
	for _, item := range scopedItems {
		if item.DeviceID == macC.id {
			t.Fatal("scoped caller saw out-of-scope device C")
		}
	}
	if !scopedItems[0].StartsAt.Equal(startFirst) || !scopedItems[1].StartsAt.Equal(startFirst) || scopedItems[0].ID >= scopedItems[1].ID || scopedItems[2].ID != reqSecond.ID {
		t.Fatalf("unexpected ordering: %+v", scopedItems)
	}

	// Keyset pagination crosses tied starts_at without skipping rows.
	page1 := f.scheduledList(t, fleetOp, f.script, "?limit=2")
	if len(page1) != 2 {
		t.Fatalf("page1 len = %d, want 2", len(page1))
	}
	page2 := f.scheduledList(t, fleetOp, f.script, "?limit=2&after="+page1[1].StartsAt.Format(time.RFC3339Nano)+"&afterId="+page1[1].ID)
	if len(page2) != 2 || page2[0].ID == page1[1].ID || page2[1].ID != reqSecond.ID {
		t.Fatalf("page2 = %+v", page2)
	}

	// Scoped caller gets 404 cancelling out-of-scope device C, leaving it open.
	var reqC string
	for _, r := range reqsFirst {
		if r.DeviceID == macC.id {
			reqC = r.ID
		}
	}
	if resp := f.people.call(scopedOp, http.MethodPost, f.path("/scheduled-runs/"+reqC+"/cancel"), map[string]any{}); resp.Code != http.StatusNotFound {
		t.Fatalf("scoped cancel out-of-scope = %d, want 404", resp.Code)
	}
	f.wantOpen(t, "out-of-scope cancel left request open", macC, 1)

	// Scoped caller cancels in-scope scheduled run cleanly with audit and closedRequests visibility.
	cancelResp := f.people.call(scopedOp, http.MethodPost, f.path("/scheduled-runs/"+reqSecond.ID+"/cancel"), map[string]any{})
	if cancelResp.Code != http.StatusNoContent {
		t.Fatalf("cancel = %d %s, want 204", cancelResp.Code, cancelResp.Body)
	}
	var reason string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1 AND completed_at IS NOT NULL`, reqSecond.ID).Scan(&reason); err != nil || reason != "cancelled" {
		t.Fatalf("cancelled row reason = %q (%v), want cancelled", reason, err)
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='operation.schedule.cancelled' AND actor_user_id=$1 AND subject_id=$2`, scopedOp.session.UserID, reqSecond.ID); got != 1 {
		t.Fatalf("schedule cancel audit count = %d, want 1", got)
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$1 AND data->>'operationId'=$2 AND data->>'targetState'='cancelled' AND data->>'terminalDisposition'='cancelled'`, macA.id, reqSecond.ID); got != 1 {
		t.Fatalf("target terminal cancel audit count = %d, want 1", got)
	}
	// Repeating cancel returns 409 Conflict.
	if second := f.people.call(scopedOp, http.MethodPost, f.path("/scheduled-runs/"+reqSecond.ID+"/cancel"), map[string]any{}); second.Code != http.StatusConflict {
		t.Fatalf("repeat cancel = %d, want 409", second.Code)
	}
	// Appears in closedRequests with closedReason = "cancelled".
	runsResp := f.people.call(scopedOp, http.MethodGet, f.path("/runs"), nil)
	var history struct {
		ClosedRequests []managedscript.ClosedRequest `json:"closedRequests"`
	}
	if runsResp.Code != http.StatusOK || json.Unmarshal(runsResp.Body.Bytes(), &history) != nil {
		t.Fatalf("runs history = %d %s", runsResp.Code, runsResp.Body)
	}
	if !slices.ContainsFunc(history.ClosedRequests, func(c managedscript.ClosedRequest) bool { return c.ID == reqSecond.ID && c.ClosedReason == "cancelled" }) {
		t.Fatalf("closedRequests = %+v, want cancelled %s", history.ClosedRequests, reqSecond.ID)
	}

	// Real concurrent fetch vs cancel race: endpoint lock before request lock
	// guarantees strict mutual exclusion (never both handed out and cancelled).
	for range 6 {
		raceMac := f.newMac(t)
		raceReq := f.schedule(t, fleetOp, f.script, f.dbNow(t).Add(time.Hour).Truncate(time.Second), raceMac)[0]
		dueStart := f.dbNow(t).Add(-time.Minute).Truncate(time.Second)
		dueExpires := dueStart.Add(time.Duration(managedscript.Limits().RunNowWindowSeconds) * time.Second)
		f.exec(t, `UPDATE managed_script_run_requests SET requested_at=$2, starts_at=$3, expires_at=$4 WHERE id=$1`,
			raceReq.ID, dueStart.Add(-time.Hour), dueStart, dueExpires)

		cancelReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, f.path("/scheduled-runs/"+raceReq.ID+"/cancel"), bytes.NewReader([]byte(`{}`)))
		cancelReq.Header.Set("Content-Type", "application/json")
		csrf := base64.RawURLEncoding.EncodeToString(fleetOp.csrf)
		cancelReq.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(fleetOp.token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		cancelReq.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		cancelReq.Header.Set("X-CSRF-Token", csrf)
		cancelReq.Header.Set("Sec-Fetch-Site", "same-origin")
		cancelReq.Header.Set("Sec-Fetch-Mode", "cors")
		cancelReq.Header.Set("Origin", ownerOperationTestOrigin)
		fetchReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, agentScriptWorkPath, http.NoBody)
		fetchReq.Header.Set("Authorization", "Bearer "+raceMac.token)

		var wg sync.WaitGroup
		start := make(chan struct{})
		var cancelCode, fetchCode int
		var fetchBody []byte
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			rec := httptest.NewRecorder()
			f.people.router.ServeHTTP(rec, cancelReq)
			cancelCode = rec.Code
		}()
		go func() {
			defer wg.Done()
			<-start
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, fetchReq)
			fetchCode = rec.Code
			fetchBody = rec.Body.Bytes()
		}()
		close(start)
		wg.Wait()

		var handedOut bool
		if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM script_work_documents d JOIN script_work_entries e ON e.document_id=d.id WHERE d.device_id=$1 AND e.entry_id=$2)`, raceMac.id, raceReq.ID).Scan(&handedOut); err != nil {
			t.Fatal(err)
		}
		var closed string
		if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1`, raceReq.ID).Scan(&closed); err != nil {
			t.Fatal(err)
		}
		switch cancelCode {
		case http.StatusNoContent:
			if handedOut || closed != "cancelled" {
				t.Fatalf("cancel won (204) but handedOut=%t closed=%q fetchCode=%d", handedOut, closed, fetchCode)
			}
			if fetchCode == http.StatusOK {
				var env protocol.ScriptWorkEnvelopeV1
				if json.Unmarshal(fetchBody, &env) == nil {
					if payload, err := protocol.DecodeScriptWorkPayloadV1([]byte(env.Payload)); err == nil && slices.Contains(workIDs(payload), raceReq.ID) {
						t.Fatalf("cancelled request %s was delivered in fetch response", raceReq.ID)
					}
				}
			}
		case http.StatusConflict:
			if !handedOut || closed == "cancelled" || fetchCode != http.StatusOK {
				t.Fatalf("cancel conflicted (409) but handedOut=%t closed=%q fetchCode=%d", handedOut, closed, fetchCode)
			}
		default:
			t.Fatalf("unexpected race outcome cancel=%d fetch=%d handedOut=%t closed=%q", cancelCode, fetchCode, handedOut, closed)
		}
	}
}

func TestScriptRunEqualExpiryIsolation(t *testing.T) {
	t.Parallel()
	f := newScriptRequesterFixture(t)
	f.pollContext = auth.NewDeliveryFixture(t)
	mac := f.newMac(t)
	mac2 := f.newMac(t)
	office := f.people.group(f.admin, "Isolation Office", mac.id, mac2.id)

	// Requesters: human Operator, Admin (scripts.manage), two selected tokens.
	op := f.people.person(authz.Operator)
	admin := f.people.person(authz.Admin)
	selImmediate := f.selectedScriptCaller(t, f.admin, true, office)
	selScheduled := f.selectedScriptCaller(t, f.admin, true, office)

	// Seed a real macOS compliance check policy assigned to office with failing
	// agent-reporting posture on both Macs so remediation delivery revalidation
	// passes checkRequester's live posture and scope checks.
	var approvalID string
	if err := f.h.ApplicationPool().QueryRow(t.Context(),
		`SELECT id::text FROM managed_script_assignments WHERE script_id=$1 AND removed_at IS NULL AND approved_revision=1 ORDER BY id LIMIT 1`, f.script).Scan(&approvalID); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO runtime_settings(key, value, revision, updated_by_user_id, updated_by_session_id, updated_at)
		VALUES('notifications.endpointStoppedReportingSeconds', '86400'::jsonb, 1, $1, $2, clock_timestamp())
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, revision=runtime_settings.revision+1, updated_by_user_id=EXCLUDED.updated_by_user_id, updated_by_session_id=EXCLUDED.updated_by_session_id, updated_at=EXCLUDED.updated_at`,
		f.admin.session.UserID, f.admin.session.ID)
	f.exec(t, `UPDATE managed_endpoints SET platform='macos', first_authoritative_activity_at=now()-interval '2 days', last_seen_at=now()-interval '2 days'
		WHERE id IN ($1, $2)`, mac.id, mac2.id)
	policyID := uuid.NewString()
	remediationID := uuid.NewString()
	f.exec(t, `INSERT INTO compliance_check_policies(id,name,platform,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Equal Expiry Policy','macos',1,$2,now(),now())`, policyID, admin.session.UserID)
	f.exec(t, `INSERT INTO compliance_check_policy_revisions(policy_id,revision,name,rule_ids,group_ids,platform_policy_version,retired,changed_by_user_id,changed_at)
		VALUES($1,1,'Equal Expiry Policy','{agent-reporting}',ARRAY[$3::uuid],3,false,$2,now())`, policyID, admin.session.UserID, office)
	f.exec(t, `INSERT INTO compliance_check_policy_groups(policy_id,group_id) VALUES($1,$2)`, policyID, office)
	f.exec(t, `INSERT INTO posture_script_actions(policy_id,revision,script_id,script_revision,approval_assignment_id,retry_cap,agent_use_id)
		VALUES($1,1,$2,1,$3,1,NULL)`, policyID, f.script, approvalID)

	// Queue an immediate run (op + selImmediate share this cohort), a scheduled run
	// (selScheduled), and a remediation run (admin, attempt=0). Give ALL THREE the
	// exact same expires_at timestamp.
	immID := f.request(t, op, f.script, mac)
	if joined := f.request(t, selImmediate, f.script, mac); joined != immID {
		t.Fatalf("selected co-requester got %s, want shared immediate %s", joined, immID)
	}
	var sharedExpires time.Time
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT expires_at FROM managed_script_run_requests WHERE id=$1`, immID).Scan(&sharedExpires); err != nil {
		t.Fatal(err)
	}
	schedReq := f.schedule(t, selScheduled, f.script, f.dbNow(t).Add(2*time.Hour).Truncate(time.Second), mac)[0]
	dueStart := f.dbNow(t).Add(-time.Minute).Truncate(time.Second)
	f.exec(t, `UPDATE managed_script_run_requests SET requested_at=$2, starts_at=$3, expires_at=$4 WHERE id=$1`,
		schedReq.ID, dueStart.Add(-time.Hour), dueStart, sharedExpires)
	f.exec(t, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at,
		remediation_policy_id,remediation_revision,episode_id,attempt,agent_use_id)
		VALUES($1,$2,1,$3,'run-now',$4,$5,$6,$7,1,$1,0,NULL)`,
		remediationID, f.script, mac.id, admin.session.UserID, dueStart, sharedExpires, policyID)

	// A second immediate request joins ONLY the immediate cohort, never scheduled or remediation.
	if joinedAgain := f.request(t, admin, f.script, mac); joinedAgain != immID {
		t.Fatalf("admin immediate join = %s, want %s", joinedAgain, immID)
	}

	// A second scheduled request for the same time creates its own distinct request ID.
	schedSecond := f.schedule(t, op, f.script, f.dbNow(t).Add(2*time.Hour).Truncate(time.Second), mac)[0]
	if schedSecond.ID == schedReq.ID || schedSecond.ID == immID {
		t.Fatalf("second scheduled request coalesced: %s", schedSecond.ID)
	}
	f.exec(t, `UPDATE managed_script_run_requests SET completed_at=clock_timestamp(), closed_reason='cancelled' WHERE id=$1`, schedSecond.ID)

	// All three due runs arrive on the Mac as three distinct entries.
	held := f.fresh(t, mac)
	gotIDs := workIDs(held)
	wantIDs := []string{immID, schedReq.ID, remediationID}
	slices.Sort(wantIDs)
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("delivered entries = %v, want %v", gotIDs, wantIDs)
	}

	entryByID := func(id string) protocol.ScriptWorkEntryV1 {
		t.Helper()
		for _, entry := range held.Entries {
			if entry.EntryID == id {
				return entry
			}
		}
		t.Fatalf("entry %s missing from payload", id)
		return protocol.ScriptWorkEntryV1{}
	}

	// Answering the immediate run settles ONLY the immediate cohort (op + selImmediate + admin),
	// leaving scheduled and remediation open.
	immRun := runOf(held, entryByID(immID), 0)
	f.report(t, mac, immRun, http.StatusOK)
	f.wantOpen(t, "scheduled and remediation stay open after immediate answered", mac, 2)
	for _, stillOpen := range []string{schedReq.ID, remediationID} {
		var open bool
		if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT completed_at IS NULL FROM managed_script_run_requests WHERE id=$1`, stillOpen).Scan(&open); err != nil || !open {
			t.Fatalf("request %s was settled by immediate report", stillOpen)
		}
	}

	// Selected token on immediate cohort sees ONLY immRun; selScheduled sees 0 runs so far.
	readRuns := func(caller scriptCaller) []managedscript.RunView {
		t.Helper()
		resp := f.people.call(caller, http.MethodGet, f.path("/runs"), nil)
		var page struct{ Items []managedscript.RunView }
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &page) != nil {
			t.Fatalf("runs for %s = %d %s", caller.name, resp.Code, resp.Body)
		}
		return page.Items
	}
	if items := readRuns(selImmediate); len(items) != 1 || items[0].RunID != immRun.RunID {
		t.Fatalf("selImmediate runs = %+v, want only immRun", items)
	}
	if items := readRuns(selScheduled); len(items) != 0 {
		t.Fatalf("selScheduled saw immediate run at equal expiry: %+v", items)
	}

	// Answer the scheduled run: settles ONLY schedReq, leaves remediation open.
	// selScheduled sees ONLY schedRun, selImmediate still sees ONLY immRun!
	schedRun := runOf(held, entryByID(schedReq.ID), 0)
	f.report(t, mac, schedRun, http.StatusOK)
	f.wantOpen(t, "remediation stays open after scheduled answered", mac, 1)
	if items := readRuns(selScheduled); len(items) != 1 || items[0].RunID != schedRun.RunID {
		t.Fatalf("selScheduled runs = %+v, want only schedRun", items)
	}
	if items := readRuns(selImmediate); len(items) != 1 || items[0].RunID != immRun.RunID {
		t.Fatalf("selImmediate saw scheduled run at equal expiry: %+v", items)
	}

	// Answer remediation run: neither selected token may see remediation's run!
	remRun := runOf(held, entryByID(remediationID), 0)
	f.report(t, mac, remRun, http.StatusOK)
	f.wantOpen(t, "all three answered", mac, 0)
	if items := readRuns(selImmediate); len(items) != 1 || items[0].RunID != immRun.RunID {
		t.Fatalf("selImmediate saw remediation run at equal expiry: %+v", items)
	}
	if items := readRuns(selScheduled); len(items) != 1 || items[0].RunID != schedRun.RunID {
		t.Fatalf("selScheduled saw remediation run at equal expiry: %+v", items)
	}

	// Test closeUnapprovedRuns isolation & late-result isolation on mac2
	// with equal expires_at across immediate (kept by Admin), scheduled (Operator),
	// and remediation (Admin — must NOT borrow personal scripts.manage!).
	imm2 := f.request(t, admin, f.script, mac2)
	var exp2 time.Time
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT expires_at FROM managed_script_run_requests WHERE id=$1`, imm2).Scan(&exp2); err != nil {
		t.Fatal(err)
	}
	sched2 := f.schedule(t, op, f.script, f.dbNow(t).Add(2*time.Hour).Truncate(time.Second), mac2)[0]
	due2 := f.dbNow(t).Add(-time.Minute).Truncate(time.Second)
	f.exec(t, `UPDATE managed_script_run_requests SET requested_at=$2, starts_at=$3, expires_at=$4 WHERE id=$1`,
		sched2.ID, due2.Add(-time.Hour), due2, exp2)
	rem2 := uuid.NewString()
	f.exec(t, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at,
		remediation_policy_id,remediation_revision,episode_id,attempt,agent_use_id)
		VALUES($1,$2,1,$3,'run-now',$4,$5,$6,$7,1,$1,0,NULL)`,
		rem2, f.script, mac2.id, admin.session.UserID, due2, exp2, policyID)

	// Hand out all three, then withdraw live assignments: Admin's immediate run stays
	// alive, while Operator's scheduled run AND Admin's remediation run close as approval-ended!
	held2 := f.fresh(t, mac2)
	f.withdraw(t)
	for id, want := range map[string]string{
		imm2:      "",
		sched2.ID: "approval-ended",
		rem2:      "approval-ended",
	} {
		var got string
		if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1`, id).Scan(&got); err != nil || got != want {
			t.Fatalf("after withdrawal request %s closed_reason = %q (%v), want %q", id, got, err, want)
		}
	}

	// ClosedRequests reports BOTH withdrawn isolated requests (sched2 and rem2)
	// independently, without collapsing them with imm2 or each other.
	runsResp := f.people.call(f.admin, http.MethodGet, f.path("/runs"), nil)
	var history2 struct {
		ClosedRequests []managedscript.ClosedRequest `json:"closedRequests"`
	}
	if runsResp.Code != http.StatusOK || json.Unmarshal(runsResp.Body.Bytes(), &history2) != nil {
		t.Fatalf("runs history2 = %d %s", runsResp.Code, runsResp.Body)
	}
	for _, wantClosed := range []string{sched2.ID, rem2} {
		if !slices.ContainsFunc(history2.ClosedRequests, func(c managedscript.ClosedRequest) bool {
			return c.ID == wantClosed && c.ClosedReason == "approval-ended"
		}) {
			t.Fatalf("closedRequests missing isolated withdrawal %s: %+v", wantClosed, history2.ClosedRequests)
		}
	}

	// Late result for withdrawn sched2 settles ONLY sched2 to 'answered', leaving
	// imm2 open and rem2 still 'approval-ended'.
	var sched2Entry protocol.ScriptWorkEntryV1
	for _, e := range held2.Entries {
		if e.EntryID == sched2.ID {
			sched2Entry = e
		}
	}
	f.report(t, mac2, runOf(held2, sched2Entry, 0), http.StatusOK)
	for id, want := range map[string]string{
		imm2:      "",
		sched2.ID: "answered",
		rem2:      "approval-ended",
	} {
		var got string
		if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1`, id).Scan(&got); err != nil || got != want {
			t.Fatalf("after late sched2 report request %s closed_reason = %q (%v), want %q", id, got, err, want)
		}
	}
}
