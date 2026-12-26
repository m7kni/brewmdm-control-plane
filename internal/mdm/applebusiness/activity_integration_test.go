package applebusiness

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

type auditRow struct {
	eventType string
	actor     uuid.UUID
	subject   uuid.UUID
	data      map[string]any
}

func (d *orgDatabase) audits(t *testing.T, activity uuid.UUID) []auditRow {
	t.Helper()
	rows, err := d.h.MigrationPool().Query(t.Context(), `SELECT event_type,actor_user_id,subject_id,data FROM audit_events WHERE subject_id=$1 ORDER BY occurred_at,id`, activity)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var row auditRow
		var raw []byte
		if err := rows.Scan(&row.eventType, &row.actor, &row.subject, &raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &row.data); err != nil {
			t.Fatal(err)
		}
		out = append(out, row)
	}
	return out
}

func (d *orgDatabase) activity(t *testing.T, id uuid.UUID) (outcome, cause, appleID string, devices int) {
	t.Helper()
	var c, a *string
	if err := d.h.MigrationPool().QueryRow(t.Context(), `SELECT outcome,cause,apple_activity_id,(SELECT count(*) FROM apple_business_activity_devices WHERE activity_id=a.id) FROM apple_business_activities a WHERE id=$1`, id).Scan(&outcome, &c, &a, &devices); err != nil {
		t.Fatal(err)
	}
	if c != nil {
		cause = *c
	}
	if a != nil {
		appleID = *a
	}
	return outcome, cause, appleID, devices
}

func TestActivityServiceAdmitsRecordsAndSubmitsOnce(t *testing.T) {
	logs := captureLogs(t)
	ctx := t.Context()
	d := startOrgDatabase(t)
	f := newOrgFixture(t)
	f.set(func(f *orgFixture) {
		f.org = []string{
			orgDevice("dev-1", "SER-A"),
			`{"type":"orgDevices","id":"dev-2","attributes":{"serialNumber":"SER-B","productFamily":"iPad"}}`,
			`{"type":"orgDevices","id":"dev-tv","attributes":{"serialNumber":"SER-TV","productFamily":"AppleTV"}}`,
			`{"type":"orgDevices","id":"dev-unknown","attributes":{"serialNumber":"SER-UNKNOWN"}}`,
		}
		f.linked = []string{"dev-1", "dev-tv", "dev-unknown"}
		for _, id := range []string{"dev-1", "dev-2", "dev-tv", "dev-unknown"} {
			f.detail[id], f.lock[id] = `{"isMdmMigrationCapable":true}`, `{"isLocked":false}`
		}
		f.detail["dev-1"] = `{"isMdmMigrationCapable":true,"mdmMigrationStatus":"REQUESTED"}`
	})
	c := f.client(t)
	sync, err := NewSync(c, d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewActivityService(c, d.pool, audit.NewPostgresAppender(), fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	owner := d.session(t, "owner")
	posts := func() int { return f.count("POST /v1/orgDeviceActivities") }

	// Before any complete listing no device is known to belong to the org.
	if _, err := service.Submit(ctx, owner, ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: fixtureServerID}); !errors.Is(err, ErrActivityUnknownDevice) {
		t.Fatalf("before a listing: %v", err)
	}
	if _, err := sync.Run(ctx); err != nil {
		t.Fatal(err)
	}

	admin := d.session(t, "admin")
	if err := AuthorizeActivities(ctx, d.pool, admin); err != nil {
		t.Fatalf("admin connection check: %v", err)
	}
	operator := d.session(t, "operator")
	if err := AuthorizeActivities(ctx, d.pool, operator); !errors.Is(err, ErrActivityForbidden) {
		t.Fatalf("operator connection check: %v", err)
	}
	if err := AuthorizeActivities(ctx, d.pool, owner); err != nil {
		t.Fatalf("owner connection check: %v", err)
	}
	if _, err := service.LookupDevice(ctx, operator, "SER-B"); !errors.Is(err, ErrActivityForbidden) {
		t.Fatalf("operator lookup: %v", err)
	}
	candidate, err := service.LookupDevice(ctx, owner, "SER-B")
	if err != nil || candidate.ID != "dev-2" || candidate.Destination != fixtureServerID || !candidate.CanAssign || candidate.CanUnassign || !candidate.CanSchedule || candidate.CanManage {
		t.Fatalf("pre-enrolment migration lookup: %+v %v", candidate, err)
	}
	pending, err := service.LookupDevice(ctx, owner, "SER-A")
	if err != nil || pending.ID != "dev-1" || pending.CanAssign || !pending.CanUnassign || pending.CanSchedule || !pending.CanManage {
		t.Fatalf("in-progress migration lookup: %+v %v", pending, err)
	}

	var body atomic.Value
	var answer atomic.Int32
	answer.Store(http.StatusCreated)
	f.set(func(f *orgFixture) {
		f.post = func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			body.Store(string(raw))
			switch status := int(answer.Load()); status {
			case http.StatusCreated:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"data":{"type":"orgDeviceActivities","id":"activity-1","attributes":{"status":"IN_PROGRESS","subStatus":"SUBMITTED"}}}`))
			case 0:
				conn, _, _ := w.(http.Hijacker).Hijack()
				_ = conn.Close()
			default:
				w.WriteHeader(status)
			}
		}
	})

	deadline := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	record, err := service.Submit(ctx, owner, ActivityInput{Type: ActivityAssignWithMigrationDeadline, Devices: []OrgDeviceID{candidate.ID}, ConfirmedServer: candidate.Destination, Deadline: deadline.Add(400 * time.Millisecond)})
	if err != nil || record.Outcome != ActivitySubmitted || record.AppleID != "activity-1" || posts() != 1 {
		t.Fatalf("schedule: %+v %v after %d posts", record, err, posts())
	}
	sent := body.Load().(string)
	if !strings.Contains(sent, `"mdmServer":{"data":{"type":"mdmServers","id":"server-1"}}`) ||
		!strings.Contains(sent, `"devices":{"data":[{"type":"orgDevices","id":"dev-2"}]}`) ||
		!strings.Contains(sent, deadline.Format("2006-01-02T15:04:05")+".000Z") {
		t.Fatalf("schedule did not name this instance's server, the selected device and the whole-second deadline: %s", sent)
	}
	if outcome, cause, appleID, devices := d.activity(t, record.ID); outcome != "submitted" || cause != "" || appleID != "activity-1" || devices != 1 {
		t.Fatalf("recorded %s/%s/%s/%d", outcome, cause, appleID, devices)
	}
	events := d.audits(t, record.ID)
	if len(events) != 2 || events[0].eventType != string(audit.MDMAppleBusinessActivityRequested) || events[1].eventType != string(audit.MDMAppleBusinessActivityResolved) {
		t.Fatalf("audit events %+v", events)
	}
	if events[0].data["deviceCount"] != float64(1) || events[0].data["migrationDeadline"] != deadline.Format(time.RFC3339) || events[1].data["outcome"] != "submitted" || events[1].data["cause"] != nil ||
		events[0].actor.String() != owner.UserID || events[1].actor.String() != owner.UserID {
		t.Fatalf("audit data %+v", events)
	}

	// Cancel carries no server; Apple's conflict is a recorded refusal.
	answer.Store(http.StatusConflict)
	record, err = service.Submit(ctx, owner, ActivityInput{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: pending.Destination})
	if err != nil || record.Outcome != ActivityRefused || record.Cause != "conflict" || posts() != 2 || strings.Contains(body.Load().(string), "mdmServer") {
		t.Fatalf("cancel: %+v %v", record, err)
	}
	if events := d.audits(t, record.ID); len(events) != 2 || events[1].data["outcome"] != "refused" || events[1].data["cause"] != "conflict" {
		t.Fatalf("refusal audit %+v", events)
	}

	// Keep the previous complete own-server snapshot, but change Apple's
	// current relationship. Neither an update nor a cancel may reach Apple.
	f.set(func(f *orgFixture) { f.assigned["dev-1"] = `{"data":{"type":"mdmServers","id":"server-other"}}` })
	if cached, err := service.LookupDevice(ctx, owner, "SER-A"); err != nil || !cached.CanManage {
		t.Fatalf("cached own linkage must still look eligible: %+v %v", cached, err)
	}
	for _, tc := range []struct {
		kind     ActivityType
		deadline time.Time
	}{
		{ActivityUpdateMigrationDeadline, deadline}, {ActivityCancelMigration, time.Time{}},
	} {
		record, err = service.Submit(ctx, owner, ActivityInput{Type: tc.kind, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: fixtureServerID, Deadline: tc.deadline})
		if err != nil || record.Outcome != ActivityRefused || record.Cause != "not-sent" || posts() != 2 {
			t.Fatalf("drift %s: %+v %v after %d posts", tc.kind, record, err, posts())
		}
	}
	const assignedPath = "/v1/orgDevices/dev-1/relationships/assignedServer"
	for _, tc := range []struct {
		name string
		set  func(*orgFixture)
	}{
		{"no assignment", func(f *orgFixture) { f.assigned["dev-1"] = `{"data":null}` }},
		{"unavailable relationship", func(f *orgFixture) { f.fail[assignedPath] = http.StatusServiceUnavailable }},
		{"completed migration", func(f *orgFixture) {
			delete(f.fail, assignedPath)
			delete(f.assigned, "dev-1")
			f.detail["dev-1"] = `{"mdmMigrationStatus":"SUCCESS"}`
		}},
	} {
		f.set(tc.set)
		record, err = service.Submit(ctx, owner, ActivityInput{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: fixtureServerID})
		if err != nil || record.Outcome != ActivityRefused || record.Cause != "not-sent" || posts() != 2 {
			t.Fatalf("%s: %+v %v after %d posts", tc.name, record, err, posts())
		}
	}
	f.set(func(f *orgFixture) {
		f.detail["dev-1"] = `{"isMdmMigrationCapable":true,"mdmMigrationStatus":"REQUESTED"}`
	})
	if _, err := service.Submit(ctx, owner, ActivityInput{Type: ActivityAssignWithMigrationDeadline, Devices: []OrgDeviceID{candidate.ID}, ConfirmedServer: "server-other", Deadline: deadline}); !errors.Is(err, ErrActivityDestinationChanged) || posts() != 2 {
		t.Fatalf("changed confirmation destination: %v after %d posts", err, posts())
	}

	// A dropped connection after Apple received the POST is unknown, and is
	// never retried.
	answer.Store(0)
	record, err = service.Submit(ctx, owner, ActivityInput{Type: ActivityUpdateMigrationDeadline, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: pending.Destination, Deadline: deadline})
	if err != nil || record.Outcome != ActivityUnknown || record.Cause != "upstream" || posts() != 3 {
		t.Fatalf("dropped update: %+v %v after %d posts", record, err, posts())
	}
	if outcome, _, _, _ := d.activity(t, record.ID); outcome != "unknown" {
		t.Fatalf("dropped update recorded as %s", outcome)
	}

	// Refused before Apple is called: nothing is sent and nothing recorded.
	var before int
	if err := d.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM apple_business_activities`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		input ActivityInput
		want  error
	}{
		"deadline beyond 90 days":        {ActivityInput{Type: ActivityAssignWithMigrationDeadline, Devices: []OrgDeviceID{"dev-1"}, Deadline: time.Now().Add(91 * 24 * time.Hour)}, ErrDeadlineOutOfBounds},
		"deadline in the past":           {ActivityInput{Type: ActivityUpdateMigrationDeadline, Devices: []OrgDeviceID{"dev-1"}, Deadline: time.Now().Add(-time.Hour)}, ErrDeadlineOutOfBounds},
		"unlisted device":                {ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-1", "dev-9"}}, ErrActivityUnknownDevice},
		"cancel without own linkage":     {ActivityInput{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"dev-2"}}, ErrActivityForbidden},
		"update mixed linkage":           {ActivityInput{Type: ActivityUpdateMigrationDeadline, Devices: []OrgDeviceID{"dev-1", "dev-2"}, Deadline: deadline}, ErrActivityForbidden},
		"schedule mixed platforms":       {ActivityInput{Type: ActivityAssignWithMigrationDeadline, Devices: []OrgDeviceID{"dev-2", "dev-tv"}, Deadline: deadline}, ErrActivityForbidden},
		"schedule an existing migration": {ActivityInput{Type: ActivityAssignWithMigrationDeadline, Devices: []OrgDeviceID{"dev-1"}, Deadline: deadline}, ErrActivityForbidden},
		"update unsupported platform":    {ActivityInput{Type: ActivityUpdateMigrationDeadline, Devices: []OrgDeviceID{"dev-tv"}, Deadline: deadline}, ErrActivityForbidden},
		"cancel unknown platform":        {ActivityInput{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"dev-unknown"}}, ErrActivityForbidden},
		"release is not offered":         {ActivityInput{Type: "RELEASE_DEVICES", Devices: []OrgDeviceID{"dev-1"}}, ErrActivityInvalid},
		"deadline on assign":             {ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-1"}, Deadline: deadline}, ErrActivityInvalid},
		"assign a device linked here":    {ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-2", "dev-1"}}, ErrActivityForbidden},
		"unassign a device not here":     {ActivityInput{Type: ActivityUnassignDevices, Devices: []OrgDeviceID{"dev-1", "dev-2"}}, ErrActivityForbidden},
	} {
		tc.input.ConfirmedServer = fixtureServerID
		if _, err := service.Submit(ctx, owner, tc.input); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// Assignment names this service too, so it needs the confirmed destination.
	if _, err := service.Submit(ctx, owner, ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-2"}}); !errors.Is(err, ErrActivityInvalid) {
		t.Errorf("assign without a confirmed destination: %v", err)
	}
	if _, err := service.Submit(ctx, owner, ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-2"}, ConfirmedServer: "server-other"}); !errors.Is(err, ErrActivityDestinationChanged) {
		t.Errorf("assign with a changed destination: %v", err)
	}
	if _, err := service.Submit(ctx, operator, ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: fixtureServerID}); !errors.Is(err, ErrActivityForbidden) {
		t.Fatalf("a role without the ADE capability: %v", err)
	}
	stale := owner
	stale.Scope = "recovery"
	if _, err := service.Submit(ctx, stale, ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: fixtureServerID}); !errors.Is(err, ErrActivityForbidden) {
		t.Fatalf("a non-general session: %v", err)
	}
	other, err := NewActivityService(c, d.pool, audit.NewPostgresAppender(), "server-2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Submit(ctx, owner, ActivityInput{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: "server-2"}); !errors.Is(err, ErrActivityForbidden) {
		t.Errorf("cancel with another service's linkage: %v", err)
	}
	var after int
	if err := d.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM apple_business_activities`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before || posts() != 3 {
		t.Fatalf("a refused activity was recorded or sent: rows %d->%d posts %d", before, after, posts())
	}

	// An accepted assignment and an earlier own-service linkage do not
	// authorise cancellation after the next complete walk drops the device.
	f.set(func(f *orgFixture) { f.linked = nil })
	if result, err := sync.Run(ctx); err != nil || !result.LinkageComplete {
		t.Fatalf("refresh own linkage: %+v %v", result, err)
	}
	if _, err := service.Submit(ctx, owner, ActivityInput{Type: ActivityCancelMigration, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: fixtureServerID}); !errors.Is(err, ErrActivityForbidden) {
		t.Fatalf("cancel after loss of linkage: %v", err)
	}
	if err := d.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM apple_business_activities`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before || posts() != 3 {
		t.Fatalf("cancel after loss of linkage was recorded or sent: rows %d->%d posts %d", before, after, posts())
	}

	// A resolved activity cannot be resolved again, even by the migration role.
	if _, err := d.h.MigrationPool().Exec(ctx, `UPDATE apple_business_activities SET outcome='submitted',cause=NULL,apple_activity_id='x' WHERE outcome='unknown'`); err == nil {
		t.Fatal("a resolved activity was resolved again")
	}

	// Plain assignment is not migration and still accepts a listed Apple TV.
	answer.Store(http.StatusCreated)
	record, err = service.Submit(ctx, owner, ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-tv"}, ConfirmedServer: fixtureServerID})
	if err != nil || record.Outcome != ActivitySubmitted || posts() != 4 {
		t.Fatalf("assign without migration: %+v %v after %d posts", record, err, posts())
	}
	if sent := body.Load().(string); !strings.Contains(sent, `"activityType":"ASSIGN_DEVICES"`) ||
		!strings.Contains(sent, `"mdmServer":{"data":{"type":"mdmServers","id":"server-1"}}`) ||
		!strings.Contains(sent, `"devices":{"data":[{"type":"orgDevices","id":"dev-tv"}]}`) {
		t.Fatalf("assignment did not name this instance's server and the selected device: %s", sent)
	}
	if events := d.audits(t, record.ID); len(events) != 2 || events[0].data["activityType"] != "ASSIGN_DEVICES" || events[1].data["outcome"] != "submitted" {
		t.Fatalf("assignment audit %+v", events)
	}

	// A fresh pending migration still assigned here can be updated normally.
	f.set(func(f *orgFixture) { f.linked = []string{"dev-1"} })
	if _, err := sync.Run(ctx); err != nil {
		t.Fatal(err)
	}
	reads := f.count("GET " + assignedPath)
	record, err = service.Submit(ctx, owner, ActivityInput{Type: ActivityUpdateMigrationDeadline, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: pending.Destination, Deadline: deadline})
	if err != nil || record.Outcome != ActivitySubmitted || posts() != 5 || f.count("GET "+assignedPath) != reads+1 || strings.Contains(body.Load().(string), "mdmServer") {
		t.Fatalf("current own-server update: %+v %v after %d posts", record, err, posts())
	}

	// Unassignment names the service the device leaves, and is audited.
	record, err = service.Submit(ctx, owner, ActivityInput{Type: ActivityUnassignDevices, Devices: []OrgDeviceID{"dev-1"}, ConfirmedServer: fixtureServerID})
	if err != nil || record.Outcome != ActivitySubmitted || posts() != 6 {
		t.Fatalf("unassign: %+v %v after %d posts", record, err, posts())
	}
	if sent := body.Load().(string); !strings.Contains(sent, `"activityType":"UNASSIGN_DEVICES"`) ||
		!strings.Contains(sent, `"mdmServer":{"data":{"type":"mdmServers","id":"server-1"}}`) ||
		!strings.Contains(sent, `"devices":{"data":[{"type":"orgDevices","id":"dev-1"}]}`) {
		t.Fatalf("unassignment did not name this instance's server and the selected device: %s", sent)
	}
	if events := d.audits(t, record.ID); len(events) != 2 || events[0].data["activityType"] != "UNASSIGN_DEVICES" || events[1].data["outcome"] != "submitted" {
		t.Fatalf("unassignment audit %+v", events)
	}

	token, use := uuid.New(), uuid.New()
	digest := sha256.Sum256(token[:])
	d.exec(t, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'activity fixture',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, token, digest[:], owner.UserID)
	d.exec(t, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, token)
	d.exec(t, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'device-activities',clock_timestamp())`, use, owner.UserID, token)
	agent := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: ActivityCapability}}
	agentCtx := auth.WithAdmittedAgent(ctx, agent)
	if device, err := service.LookupDevice(agentCtx, agent, "SER-B"); err != nil || device.ID != "dev-2" {
		t.Fatalf("agent lookup: %+v %v", device, err)
	}
	input := ActivityInput{Type: ActivityAssignDevices, Devices: []OrgDeviceID{"dev-2"}, ConfirmedServer: fixtureServerID}
	record, err = service.Submit(agentCtx, agent, input)
	if err != nil || record.Outcome != ActivitySubmitted || posts() != 7 {
		t.Fatalf("agent assignment: %+v %v", record, err)
	}
	var linked int
	if err := d.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events e JOIN api_agent_domain_events a ON a.event_id=e.id WHERE e.subject_id=$1 AND a.use_event_id=$2 AND e.actor_user_id=$3`, record.ID, use, owner.UserID).Scan(&linked); err != nil || linked != 2 {
		t.Fatalf("linked activity events = %d, %v", linked, err)
	}
	agent.AgentGrant.UseID = uuid.New()
	if _, err := service.Submit(agentCtx, agent, input); !errors.Is(err, ErrActivityForbidden) || posts() != 7 {
		t.Fatalf("unknown grant use: %v after %d posts", err, posts())
	}

	assertNoSecrets(t, "logs", logs.String(), f.secretMarkers())
	assertNoSecrets(t, "database", d.databaseText(t), f.secretMarkers())
}
