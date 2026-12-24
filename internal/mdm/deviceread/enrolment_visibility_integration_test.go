package deviceread

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestEnrolmentListVisibilityFollowsCommittedMDMContact(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startDeviceReadHarness(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	seen := time.Now().UTC().Truncate(time.Second)
	old := seen.AddDate(0, 0, -400)
	seed := func(name string, lastSeen time.Time) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, name)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally,last_seen_at)
 VALUES($1,$2,$2,'device',true,'topic','magic','aa',1,$3)`, id, name, lastSeen)
		return id
	}
	inactive := seed("visibility-inactive", old)
	current := seed("visibility-current", seen)
	owner, sid := seedDeviceReadSession(ctx, t, h)
	session := auth.Session{ID: sid.String(), UserID: owner.String(), Scope: authz.GeneralSession}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	type observation struct {
		LastSeenAt      time.Time `json:"lastSeenAt"`
		HiddenByDefault bool      `json:"hiddenByDefault"`
	}
	read := func() map[string]*observation {
		t.Helper()
		page, err := service.Enrolments(ctx, session, "", EnrolmentListActive, limits)
		if err != nil {
			t.Fatal(err)
		}
		result := map[string]*observation{}
		for _, item := range page.Enrolments {
			body, err := json.Marshal(item)
			if err != nil {
				t.Fatal(err)
			}
			var wire struct {
				Inactivity *observation `json:"inactivity"`
			}
			if err := json.Unmarshal(body, &wire); err != nil {
				t.Fatal(err)
			}
			result[item.EnrolmentID] = wire.Inactivity
		}
		for _, id := range []uuid.UUID{inactive, current} {
			if _, ok := result[id.String()]; !ok {
				t.Fatalf("record %s lost from the unfiltered list", id)
			}
		}
		if result[current.String()] != nil {
			t.Fatal("recently checked-in device labelled inactive")
		}
		return result
	}
	if got := read()[inactive.String()]; got == nil || got.HiddenByDefault || !got.LastSeenAt.Equal(old) {
		t.Fatalf("old check-in should be labelled but not hidden by default: %+v", got)
	}
	settings := runtimesettings.NewStore(h.ApplicationPool(), runtimesettings.Shipped)
	if _, err := settings.Update(ctx, session, "mdm.inventory.hideInactiveAfterDays", json.RawMessage(`30`), 0); err != nil {
		t.Fatal(err)
	}
	if got := read()[inactive.String()]; got == nil || !got.HiddenByDefault || !got.LastSeenAt.Equal(old) {
		t.Fatalf("old check-in should be hidden by the opted-in presentation policy: %+v", got)
	}
	detail, err := service.Enrolment(ctx, session, inactive.String())
	if err != nil || detail.Enrolment.State != "active" {
		t.Fatalf("hidden enrolment must remain active and directly readable: %q, %v", detail.Enrolment.State, err)
	}
	// Model the contact committed by an authenticated idle poll. A TokenUpdate
	// is not required, and the next read must use the new contact.
	exec(`INSERT INTO mdm_enrolment_connects(enrolment_id,last_connect_at) VALUES($1,$2)`, inactive, seen)
	if got := read()[inactive.String()]; got != nil {
		t.Fatalf("renewed MDM contact should restore the device: %+v", got)
	}
}
