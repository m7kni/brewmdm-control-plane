package deviceread

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seedInstalledApplications stores one acknowledged InstalledApplicationList
// reply's envelope, through the same queue and result rows the command result
// writer leaves behind. state is the queue state of the owning command.
func seedInstalledApplications(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment uuid.UUID, state, status, envelope string) {
	t.Helper()
	commandID, queueID := uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,$2,'InstalledApplicationList','command',clock_timestamp()+interval '1 hour')`, []any{commandID, uuid.NewString()}},
		{`INSERT INTO mdm_enrolment_queue (id,enrolment_id,command_id,queue_position,state) VALUES ($1,$2,$3,(SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),$4)`, []any{queueID, enrolment, commandID, state}},
		{`INSERT INTO mdm_command_results (queue_id,enrolment_id,command_id,status,raw_payload) VALUES ($1,$2,$3,$4,'result')`, []any{queueID, enrolment, commandID, status}},
		{`DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1 AND request_type='InstalledApplicationList'`, []any{enrolment}},
		{`INSERT INTO mdm_inventory_facts (enrolment_id,command_id,request_type,path,value,observed_at) VALUES ($1,$2,'InstalledApplicationList',$3,$4::jsonb,'2026-10-30T09:00:00Z')`, []any{enrolment, commandID, inventory.InstalledApplicationsPath, envelope}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
}

// BMC-0439 AC3: an iPhone's enrolment detail carries its installed apps from
// the last acknowledged reply, an invalid reply withdraws the list, and a Mac
// detail carries none.
func TestIPhoneEnrolmentDetailCarriesInstalledApplications(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	phone := seedIOSPhone(ctx, t, h, "ios-apps", true)
	mac := seedMacEndpoint(ctx, t, h, "mac-apps")
	for _, id := range []uuid.UUID{phone.enrolment, mac.enrolment} {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id); err != nil {
			t.Fatal(err)
		}
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	read := func(id uuid.UUID) EnrolmentDetail {
		t.Helper()
		detail, err := service.Enrolment(ctx, browser, id.String())
		if err != nil {
			t.Fatal(err)
		}
		return detail
	}
	if apps := read(phone.enrolment).InstalledApplications; apps == nil || apps.Status != "unavailable" || apps.Items == nil || len(apps.Items) != 0 || apps.ObservedAt != nil {
		t.Fatalf("before any reply: %+v", apps)
	}
	if apps := read(mac.enrolment).InstalledApplications; apps != nil {
		t.Fatalf("a Mac detail carries installed applications: %+v", apps)
	}
	// Schema-shaped synthetic envelope, not a device recording.
	seedInstalledApplications(ctx, t, h, phone.enrolment, "acknowledged", "Acknowledged", `{"schemaVersion":1,"state":"reported","observedCount":2,"items":[{"Identifier":"com.example.managed","Name":"Managed","ShortVersion":"1.0","Source":"Declarative Device Management"},{"Identifier":"com.example.unmanaged","Name":"Unmanaged","DynamicSize":4096,"AppStoreVendable":true}]}`)
	apps := read(phone.enrolment).InstalledApplications
	if apps == nil || apps.Status != "observed" || apps.ObservedCount != 2 || len(apps.Items) != 2 || apps.ObservedAt == nil || apps.ObservedAt.Format("2006-01-02T15:04:05Z") != "2026-10-30T09:00:00Z" {
		t.Fatalf("observed list: %+v", apps)
	}
	if apps.Items[1]["Identifier"] != "com.example.unmanaged" || apps.Items[1]["DynamicSize"] != int64(4096) || apps.Items[1]["AppStoreVendable"] != true {
		t.Fatalf("unmanaged app: %#v", apps.Items[1])
	}
	seedInstalledApplications(ctx, t, h, phone.enrolment, "acknowledged", "Acknowledged", `{"schemaVersion":1,"state":"invalid","observedCount":3000,"items":null}`)
	if apps := read(phone.enrolment).InstalledApplications; apps == nil || apps.Status != "invalid" || len(apps.Items) != 0 || apps.ObservedCount != 3000 {
		t.Fatalf("invalid list: %+v", apps)
	}
	answerTime := func() *time.Time {
		t.Helper()
		raw, err := json.Marshal(read(phone.enrolment))
		if err != nil {
			t.Fatal(err)
		}
		var detail struct {
			InventoryAnswers map[string]*time.Time `json:"inventoryAnswers"`
		}
		if err := json.Unmarshal(raw, &detail); err != nil {
			t.Fatal(err)
		}
		return detail.InventoryAnswers["InstalledApplicationList"]
	}
	var previous time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT max(received_at) FROM mdm_command_results WHERE enrolment_id=$1`, phone.enrolment).Scan(&previous); err != nil {
		t.Fatal(err)
	}
	// A reply whose command did not end acknowledged proves nothing.
	seedInstalledApplications(ctx, t, h, phone.enrolment, "failed", "Error", `{"schemaVersion":1,"state":"reported","observedCount":0,"items":[]}`)
	if apps := read(phone.enrolment).InstalledApplications; apps == nil || apps.Status != "unavailable" {
		t.Fatalf("unacknowledged reply was presented: %+v", apps)
	}
	if observed := answerTime(); observed == nil || !observed.Equal(previous) {
		t.Fatalf("failed query changed the last acknowledged answer: got %v, want %v", observed, previous)
	}
}
