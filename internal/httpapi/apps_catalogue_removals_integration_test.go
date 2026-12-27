package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

type removalScopeLookup func(context.Context, []byte, auth.Operation, ...devicescope.Target) (devicescope.Verdict, error)

func (lookup removalScopeLookup) DeviceGroupScope(ctx context.Context, token []byte, op auth.Operation, targets ...devicescope.Target) (devicescope.Verdict, error) {
	return lookup(ctx, token, op, targets...)
}

func TestAppsCatalogueRemovalRequiresManagedAndUnassigned(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	user, sid := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := appsbooks.NewCatalogueService(h.ApplicationPool(), limits)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(h.ApplicationPool())
	// Use the real scope resolver and place the scope update exactly between
	// a successful HTTP scope check and the service transaction.
	var afterScopedAdmission func()
	lookup := removalScopeLookup(func(ctx context.Context, token []byte, op auth.Operation, targets ...devicescope.Target) (devicescope.Verdict, error) {
		verdict, err := sessions.DeviceGroupScope(ctx, token, op, targets...)
		if err == nil && verdict.Restricted && verdict.Admitted && len(targets) > 0 && afterScopedAdmission != nil {
			after := afterScopedAdmission
			afterScopedAdmission = nil
			after()
		}
		return verdict, err
	})
	router, err := NewRouter(RouterConfig{ReleaseVersion: "fixture-removal", Ready: adeComposeReadiness{}, BrowserSessions: sessions, BrowserOrigin: "https://console.example.test", DeviceGroupScopes: lookup,
		AppsCatalogue: &AppsCatalogueRoutesConfig{Sessions: sessions, Service: service, Removals: service, ExpectedOrigin: "https://console.example.test", Limits: limits}})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, want int) []byte {
		t.Helper()
		req := mdmDeviceRouteRequest(method, path)
		if body != "" {
			req.Header.Set("Origin", "https://console.example.test")
			req.Header.Set("Content-Type", "application/json")
			req.Body = io.NopCloser(strings.NewReader(body))
			req.ContentLength = int64(len(body))
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, res.Code, want, res.Body)
		}
		return res.Body.Bytes()
	}
	makeGroup := func(name string) uuid.UUID {
		t.Helper()
		group := uuid.New()
		if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, group, name, user); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,decode(repeat('01',32),'hex'),$3,clock_timestamp())`, group, name, user)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return group
	}
	group, protectingGroup := makeGroup("Requested group"), makeGroup("Assigned group")
	const bundle = "com.example.requested-app"
	fixtures := []struct {
		name, observation, final string
		id                       uuid.UUID
	}{
		{"managed", "Managed", "acknowledged", uuid.New()},
		{"unmanaged", "UserInstalledApp", "not-confirmed-managed", uuid.New()},
		{"stale", "Managed", "target-changed", uuid.New()},
		{"late-assignment", "Managed", "blocked", uuid.New()},
		{"outside", "Managed", "failed", uuid.New()},
	}
	channel := func(i int) string { return "fixture-ipad-" + fixtures[i].name }
	for i, device := range fixtures {
		exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) VALUES($1,'iOS','18.4','ios','iPad',$2,$1)`, channel(i), uuid.New())
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, device.id, channel(i))
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, device.id)
		if i < len(fixtures)-1 {
			exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device.id)
		}
	}
	const removals = "/api/v1/mdm/apps-catalogue/removals"
	preview := func(kind string, target uuid.UUID, expected []uuid.UUID) string {
		t.Helper()
		wire := request(http.MethodPost, removals, fmt.Sprintf(`{"bundleIdentifier":%q,"targetKind":%q,"targetId":%q}`, bundle, kind, target), http.StatusOK)
		var selection struct {
			Confirmation string
			EnrolmentIDs []uuid.UUID
		}
		if err := json.Unmarshal(wire, &selection); err != nil || selection.Confirmation == "" || len(selection.EnrolmentIDs) != len(expected) {
			t.Fatalf("unexpected removal preview %s: %v", wire, err)
		}
		for _, id := range expected {
			if !slices.Contains(selection.EnrolmentIDs, id) {
				t.Fatalf("missing reviewed enrolment %s: %s", id, wire)
			}
		}
		return selection.Confirmation
	}
	confirmedPost := func(kind string, target uuid.UUID, confirmation string, want int) []byte {
		t.Helper()
		return request(http.MethodPost, removals, fmt.Sprintf(`{"bundleIdentifier":%q,"targetKind":%q,"targetId":%q,"confirmation":%q}`, bundle, kind, target, confirmation), want)
	}
	groupMembers := []uuid.UUID{fixtures[0].id, fixtures[1].id, fixtures[2].id, fixtures[3].id}
	post := func(kind string, target uuid.UUID, want int) []byte {
		t.Helper()
		expected := []uuid.UUID{target}
		if kind == "group" {
			expected = groupMembers
		}
		return confirmedPost(kind, target, preview(kind, target, expected), want)
	}
	accept := func(kind string, id uuid.UUID, checks int) uuid.UUID {
		t.Helper()
		var result struct {
			RequestID    uuid.UUID
			ChecksQueued int
		}
		if err := json.Unmarshal(post(kind, id, http.StatusAccepted), &result); err != nil || result.RequestID == uuid.Nil || result.ChecksQueued != checks {
			t.Fatalf("unexpected removal receipt: %+v %v", result, err)
		}
		return result.RequestID
	}

	exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, user)
	request(http.MethodPost, removals, fmt.Sprintf(`{"bundleIdentifier":%q,"targetKind":"group","targetId":%q}`, bundle, group), http.StatusForbidden)
	exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, user)

	// Narrow from the requested group to a group containing only one of its
	// devices. Neither the review nor confirmation may use the stale scope,
	// disclose the out-of-scope enrolments or queue a partial removal.
	scopeSetter := uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, scopeSetter)
	removalRole := seedProfileScopeCustomRole(ctx, t, h.ApplicationPool(), scopeSetter.String(), "Scoped removals", authz.FleetRead, authz.DeviceDestructive, authz.DeviceGroupsRead, authz.DeviceGroupsManage, authz.OperationsRead, authz.OperationsCreate, authz.SoftwareManage)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, protectingGroup, fixtures[3].id)
	exec(`UPDATE access_assignments SET role='custom',custom_role_id=$3,limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, user, scopeSetter, removalRole)
	assignRequestedScope := func() {
		t.Helper()
		exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, user, group)
	}
	narrow := func() {
		t.Helper()
		if err := pgx.BeginFunc(ctx, h.ApplicationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `DELETE FROM access_assignment_groups WHERE assignment_id=(SELECT id FROM access_assignments WHERE user_id=$1)`, user); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, user, protectingGroup)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	assignRequestedScope()
	reviewed := preview("group", group, groupMembers)
	afterScopedAdmission = narrow
	body := request(http.MethodPost, removals, fmt.Sprintf(`{"bundleIdentifier":%q,"targetKind":"group","targetId":%q}`, bundle, group), http.StatusForbidden)
	if afterScopedAdmission != nil || bytes.Contains(body, []byte(fixtures[0].id.String())) {
		t.Fatal("scope changed after HTTP admission, but preview disclosed a target or did not reach the transaction")
	}
	exec(`DELETE FROM access_assignment_groups WHERE assignment_id=(SELECT id FROM access_assignments WHERE user_id=$1)`, user)
	assignRequestedScope()
	afterScopedAdmission = narrow
	confirmedPost("group", group, reviewed, http.StatusForbidden)
	if afterScopedAdmission != nil {
		t.Fatal("confirmation did not reach the transaction after HTTP admission")
	}
	exec(`WITH restored AS (UPDATE access_assignments SET role='admin',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL WHERE user_id=$1 RETURNING id)
		DELETE FROM access_assignment_groups WHERE assignment_id IN (SELECT id FROM restored)`, user)

	exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, user)
	confirmedPost("group", group, reviewed, http.StatusForbidden)
	exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, user)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, fixtures[4].id)
	confirmedPost("group", group, reviewed, http.StatusConflict)
	exec(`DELETE FROM device_group_enrolment_membership_spans WHERE group_id=$1 AND added_revision=1 AND enrolment_id=$2`, group, fixtures[4].id)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel(0)); err != nil {
		t.Fatal(err)
	}
	confirmedPost("group", group, reviewed, http.StatusConflict)
	var checks, audits int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM mdm_managed_app_removal_checks),
		(SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested' AND actor_user_id=$1)`, user).Scan(&checks, &audits); err != nil || checks != 0 || audits != 0 {
		t.Fatalf("preview or refused confirmation changed checks or audit: %d %d %v", checks, audits, err)
	}

	declaration, revision, assignment := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed','com.example.fixture-required')`, declaration)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`, revision, declaration, fmt.Sprintf(`{"BundleID":%q,"InstallBehavior":{"Install":"Required"}}`, bundle))
	exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, assignment, declaration, fixtures[0].id)
	if body := post("group", group, http.StatusConflict); !bytes.Contains(body, []byte(declaration.String())) {
		t.Fatalf("Required refusal did not name the blocker: %s", body)
	}
	exec(`DELETE FROM mdm_declaration_assignments WHERE id=$1`, assignment)
	unit, appAssignment, job := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-library','{}')`, unit)
	exec(`INSERT INTO mdm_apps_books_jobs(id,unit_id,operation,state) VALUES($1,$2,'DISASSOCIATE','prepared')`, job, unit)
	exec(`INSERT INTO mdm_apps_books_job_assignments(job_id,unit_id,adam_id,pricing_param,serial_number) VALUES($1,$2,'123456','STDQ',$3)`, job, unit, channel(0))
	if body := post("enrolment", fixtures[0].id, http.StatusConflict); !bytes.Contains(body, []byte("licence")) {
		t.Fatalf("pending licence refusal: %s", body)
	}
	exec(`UPDATE mdm_apps_books_jobs SET state='abandoned',release_reason='not-sent',completed_at=clock_timestamp() WHERE id=$1`, job)
	assignGroup := func() {
		t.Helper()
		exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,'123456','STDQ',$3,$4,clock_timestamp())`, appAssignment, unit, protectingGroup, user)
	}
	exec(`UPDATE access_assignments SET role='custom',custom_role_id=$3,limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, user, scopeSetter, removalRole)
	assignRequestedScope()
	groupReceipt := accept("group", group, len(fixtures)-1)
	groupPath := removals + "/" + groupReceipt.String()
	var pending []appsbooks.RemovalOutcome
	if err := json.Unmarshal(request(http.MethodGet, groupPath, "", http.StatusOK), &pending); err != nil || len(pending) != len(groupMembers) {
		t.Fatalf("scoped group receipt = %+v, %v", pending, err)
	}
	for _, row := range pending {
		if !slices.Contains(groupMembers, row.EnrolmentID) || row.State != "checking" {
			t.Fatalf("unexpected pending outcome: %+v", row)
		}
	}
	exec(`WITH restored AS (UPDATE access_assignments SET role='admin',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL WHERE user_id=$1 RETURNING id)
		DELETE FROM access_assignment_groups WHERE assignment_id IN (SELECT id FROM restored)`, user)
	queue := command.NewPostgresQueue(h.ApplicationPool())
	poll := func(i int, input command.Result) command.Reply {
		t.Helper()
		reply, err := queue.ReportAndNext(ctx, fixtures[i].id, input)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	if reply := poll(4, command.Result{Status: "Idle"}); reply.Command != nil {
		t.Fatalf("group command reached a nonmember: %s", reply.Command.RequestType)
	}
	directReceipt := accept("enrolment", fixtures[4].id, 1)
	const redemption = "FIXTURE-REDEMPTION-VALUE"
	for i, device := range fixtures {
		check := poll(i, command.Result{Status: "Idle"})
		if check.Command == nil || check.Command.RequestType != "ManagedApplicationList" {
			t.Fatalf("initial command for %s: %+v", device.name, check.Command)
		}
		var probe struct {
			Command struct{ Identifiers []string }
		}
		if err := plist.Unmarshal(check.Body, &probe); err != nil || len(probe.Command.Identifiers) != 1 || probe.Command.Identifiers[0] != bundle {
			t.Fatalf("check did not request the exact app: %+v %v", probe, err)
		}
		switch i {
		case 2:
			exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel(i))
		case 3:
			assignGroup()
		}
		raw, err := plist.Marshal(map[string]any{"Status": "Acknowledged", "CommandUUID": check.Command.UUID, "UDID": channel(i),
			"ManagedApplicationList": map[string]any{bundle: map[string]string{"Status": device.observation, "UnusedRedemptionCode": redemption}, "com.example.other-app": map[string]string{"Status": "Managed"}}})
		if err != nil {
			t.Fatal(err)
		}
		remove := poll(i, command.Result{Status: "Acknowledged", CommandUUID: check.Command.UUID, Raw: raw})
		if i == 1 || i == 2 || i == 3 {
			if remove.Command != nil {
				t.Fatalf("unsafe command for %s: %s", device.name, remove.Command.RequestType)
			}
			continue
		}
		if remove.Command == nil || remove.Command.RequestType != "RemoveApplication" {
			t.Fatalf("no removal for %s: %+v", device.name, remove.Command)
		}
		var recorded int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE command_uuid IN ($1,$2) AND requested_by_user_id=$3 AND request_authority=$4`, check.Command.UUID, remove.Command.UUID, user, authz.DeviceDestructive).Scan(&recorded); err != nil || recorded != 2 {
			t.Fatalf("management check and removal requesters = %d, %v", recorded, err)
		}
		var wire struct{ Command struct{ Identifier string } }
		if err := plist.Unmarshal(remove.Body, &wire); err != nil || wire.Command.Identifier != bundle {
			t.Fatalf("wrong app targeted: %+v %v", wire, err)
		}
		status := "Acknowledged"
		if i == 4 {
			status = "Error"
		}
		poll(i, command.Result{Status: status, CommandUUID: remove.Command.UUID})
	}
	outcomes := make(map[uuid.UUID]struct {
		State   string
		Blocker *string
	})
	for _, receipt := range []uuid.UUID{groupReceipt, directReceipt} {
		var rows []struct {
			EnrolmentID uuid.UUID
			State       string
			Blocker     *string
		}
		wire := request(http.MethodGet, "/api/v1/mdm/apps-catalogue/removals/"+receipt.String(), "", http.StatusOK)
		if err := json.Unmarshal(wire, &rows); err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			outcomes[row.EnrolmentID] = struct {
				State   string
				Blocker *string
			}{row.State, row.Blocker}
		}
	}
	for _, device := range fixtures {
		if got := outcomes[device.id].State; got != device.final {
			t.Errorf("%s outcome = %q, want %q", device.name, got, device.final)
		}
	}
	if blocker := outcomes[fixtures[3].id].Blocker; blocker == nil || !strings.Contains(*blocker, protectingGroup.String()) {
		t.Fatalf("late group blocker missing: %v", blocker)
	}
	var audited, leaked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested' AND actor_user_id=$1 AND data->>'command'='RemoveApplication'`, user).Scan(&audited); err != nil || audited != len(fixtures) {
		t.Fatalf("audited requests = %d %v", audited, err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_command_result_history WHERE position(convert_to($1,'UTF8') IN raw_payload)>0`, redemption).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("redemption secret copies = %d %v", leaked, err)
	}

	// The same session and receipt can outlive the scope that admitted the
	// request. Its readback must use the current scope, not the old selection.
	exec(`UPDATE access_assignments SET role='custom',custom_role_id=$3,limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, user, scopeSetter, removalRole)
	exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, user, protectingGroup)
	var scoped []appsbooks.RemovalOutcome
	wire := request(http.MethodGet, groupPath, "", http.StatusOK)
	if err := json.Unmarshal(wire, &scoped); err != nil || len(scoped) != 1 || scoped[0].EnrolmentID != fixtures[3].id || scoped[0].State != "blocked" {
		t.Fatalf("readback after scope narrowing did not return only the visible outcome: %s (%v)", wire, err)
	}
	request(http.MethodGet, removals+"/"+directReceipt.String(), "", http.StatusNotFound)

	// A scope with no groups still restricts the caller.
	exec(`DELETE FROM access_assignment_groups WHERE assignment_id=(SELECT id FROM access_assignments WHERE user_id=$1)`, user)
	request(http.MethodGet, groupPath, "", http.StatusNotFound)
}
