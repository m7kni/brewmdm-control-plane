package deviceread

import (
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/plist"
)

func TestMacUserListObservationNeedsGenuineDeviceResult(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "fixture-users-mac")
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	read, err := NewService(pool, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	queue := command.NewPostgresQueue(pool)

	observedAt := func() *time.Time {
		t.Helper()
		detail, err := read.Enrolment(ctx, browser, mac.enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		observed, eligible := detail.InventoryAnswers["UserList"]
		if !eligible {
			t.Fatal("the supervised Mac is not eligible for a user list")
		}
		return observed
	}
	assertNames := func(want ...string) {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT f.value #>> '{}' FROM mdm_inventory_facts f WHERE enrolment_id=$1 AND request_type='UserList' AND path LIKE 'UserList/Users/%/UserName' ORDER BY path`, mac.enrolment)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			got = append(got, name)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("observed names = %v, want %v", got, want)
		}
	}
	send := func() string {
		t.Helper()
		id := uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": "UserList"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: mac.enrolment, UUID: id, RequestType: "UserList", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, mac.enrolment, command.Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != id {
			t.Fatalf("deliver UserList: %+v, %v", reply, err)
		}
		return id
	}
	report := func(id, status string, users any) {
		t.Helper()
		payload := map[string]any{"CommandUUID": id, "UDID": mac.channel, "Status": status}
		if users != nil {
			payload["Users"] = users
		}
		raw, err := plist.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, mac.enrolment, command.Result{CommandUUID: id, Status: status, Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}

	initial := send()
	if got := observedAt(); got != nil {
		t.Fatalf("delivery alone reported a new observation: %v", got)
	}
	users := []any{map[string]any{"UserName": "fixture-account"}}
	report(initial, "Acknowledged", users)
	first := observedAt()
	if first == nil {
		t.Fatal("valid user list did not establish an observation")
	}
	assertNames("fixture-account")

	for _, fixture := range []struct {
		name, status string
		users        any
	}{
		{"bare acknowledgement", "Acknowledged", nil},
		{"not a list", "Acknowledged", "not-an-array"},
		{"unnamed row", "Acknowledged", []any{map[string]any{"UID": 501}}},
		{"failed query", "Error", []any{}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			report(send(), fixture.status, fixture.users)
			if got := observedAt(); got == nil || !got.Equal(*first) {
				t.Fatalf("reply replaced observation time: got %v, want %v", got, first)
			}
			assertNames("fixture-account")
		})
	}

	emptyID := send()
	report(emptyID, "Acknowledged", []any{})
	empty := observedAt()
	if empty == nil || !empty.After(*first) {
		t.Fatalf("valid empty list did not establish a newer observation: %v", empty)
	}
	assertNames()
	for _, id := range []string{initial, emptyID} {
		report(id, "Acknowledged", users)
		if got := observedAt(); got == nil || !got.Equal(*empty) {
			t.Fatalf("replayed reply replaced the empty observation: got %v, want %v", got, empty)
		}
		assertNames()
	}

	// Authenticate retires the old queue even if the enrolment ID survives.
	// Retained inventory alone must not be presented as a current reply.
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	if got := observedAt(); got != nil {
		t.Fatalf("retained inventory became a current observation: %v", got)
	}
}

func TestMacDeleteUserAcknowledgementRequestsFreshUserList(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	mac := seedMacEndpoint(ctx, t, h, "fixture-delete-user-mac")
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	read, err := NewService(pool, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	queue := command.NewPostgresQueue(pool)
	observedAt := func() *time.Time {
		t.Helper()
		detail, err := read.Enrolment(ctx, browser, mac.enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		return detail.InventoryAnswers["UserList"]
	}
	userListRows := func() int {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='UserList'`, mac.enrolment).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	names := func() []string {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT value #>> '{}' FROM mdm_inventory_facts WHERE enrolment_id=$1 AND request_type='UserList' AND path LIKE 'UserList/Users/%/UserName' ORDER BY value #>> '{}'`, mac.enrolment)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			got = append(got, name)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}
	// enqueue queues a command and returns the device's next command after an
	// Idle poll, which must be the one queued.
	enqueue := func(requestType string, fields map[string]any) string {
		t.Helper()
		id := uuid.NewString()
		fields["RequestType"] = requestType
		raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": fields})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: mac.enrolment, UUID: id, RequestType: requestType, Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, mac.enrolment, command.Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != id {
			t.Fatalf("deliver %s: %+v, %v", requestType, reply, err)
		}
		return id
	}
	report := func(id, status string, users any) command.Reply {
		t.Helper()
		payload := map[string]any{"CommandUUID": id, "UDID": mac.channel, "Status": status}
		if users != nil {
			payload["Users"] = users
		}
		raw, err := plist.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, mac.enrolment, command.Result{CommandUUID: id, Status: status, Raw: raw})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	list := func(names ...string) []any {
		users := make([]any, 0, len(names))
		for _, name := range names {
			users = append(users, map[string]any{"UserName": name})
		}
		return users
	}

	report(enqueue("UserList", map[string]any{}), "Acknowledged", list("fixture-account", "fixture-leaver"))
	before := observedAt()
	if before == nil || !slices.Equal(names(), []string{"fixture-account", "fixture-leaver"}) {
		t.Fatalf("initial list not observed: %v %v", before, names())
	}

	// A refused deletion (for example the last administrator) changes nothing
	// on the Mac, so it asks for no new list.
	refused := enqueue("DeleteUser", map[string]any{"UserName": "fixture-account"})
	if reply := report(refused, "Error", nil); reply.Command != nil {
		t.Fatalf("a failed deletion queued %s", reply.Command.RequestType)
	}
	if got := userListRows(); got != 1 {
		t.Fatalf("UserList rows after a failed deletion = %d, want 1", got)
	}

	deletion := enqueue("DeleteUser", map[string]any{"UserName": "fixture-leaver"})
	reply := report(deletion, "Acknowledged", nil)
	if reply.Command == nil || reply.Command.RequestType != "UserList" {
		t.Fatalf("acknowledged deletion did not send a fresh UserList: %+v", reply.Command)
	}
	if got := observedAt(); got == nil || !got.Equal(*before) {
		t.Fatalf("the deletion acknowledgement alone changed the observation: %v", got)
	}
	report(reply.Command.UUID, "Acknowledged", list("fixture-account"))
	after := observedAt()
	if after == nil || !after.After(*before) {
		t.Fatalf("the fresh list did not advance the observation: %v, before %v", after, before)
	}
	if got := names(); !slices.Equal(got, []string{"fixture-account"}) {
		t.Fatalf("names after deletion = %v, want [fixture-account]", got)
	}
	// A repeated acknowledgement of the same deletion asks for no second list.
	if replay := report(deletion, "Acknowledged", nil); replay.Command != nil {
		t.Fatalf("a replayed acknowledgement queued %s", replay.Command.RequestType)
	}
	if got := userListRows(); got != 2 {
		t.Fatalf("UserList rows after a replayed acknowledgement = %d, want 2", got)
	}
}
