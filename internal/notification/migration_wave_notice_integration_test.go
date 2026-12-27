package notification

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A migration wave notice reads as counts and a link to the wave, in email and
// in the payloads the other destinations get.
func TestMigrationWaveNoticeSaysWhichWaveAndHowMany(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := testdb.StartWithSchema(t, fullSchemaSource(t))
	owner, wave, failed, finished := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
		{`INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at) VALUES($1,'Pilot',$2,now(),now())`, []any{wave, owner}},
		{`INSERT INTO mdm_migration_wave_notices(id,wave_id,kind,newly_failed,waiting_devices,moved_devices,failed_devices,raised_at)
VALUES($1,$3,'devices-failed',2,4,5,3,'2026-12-01T09:00:00Z'),($2,$3,'finished',0,0,9,3,'2026-12-01T09:00:00Z')`, []any{failed, finished, wave}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	dispatcher := &Dispatcher{pool: h.ApplicationPool(), publicOrigin: "https://console.example.test"}
	for _, tc := range []struct {
		event  EventType
		record uuid.UUID
		want   map[string]string
	}{
		{MigrationWaveDevicesFailed, failed, map[string]string{"Wave": "Pilot", "Newly failed": "2", "Waiting": "4", "Moved": "5", "Failed": "3"}},
		{MigrationWaveFinished, finished, map[string]string{"Wave": "Pilot", "Moved": "9", "Failed": "3"}},
	} {
		details, err := dispatcher.notificationSourceDetails(ctx, tc.event, tc.record)
		if err != nil {
			t.Fatalf("%s: %v", tc.event, err)
		}
		if want := "https://console.example.test/devices/enrolment/migration/" + wave.String(); details.Link != want {
			t.Errorf("%s: link = %q, want %q", tc.event, details.Link, want)
		}
		got := map[string]string{}
		for _, fact := range details.Facts {
			got[fact.Label] = fact.Value
		}
		if !strings.Contains(got["Occurred"], "2026") {
			t.Errorf("%s: occurred = %q", tc.event, got["Occurred"])
		}
		delete(got, "Occurred")
		if !maps.Equal(got, tc.want) {
			t.Errorf("%s: facts = %v, want %v", tc.event, got, tc.want)
		}
		raw, err := dispatcher.deliveryPayload(ctx, "webhook", string(tc.event), tc.record)
		if err != nil {
			t.Fatalf("%s: %v", tc.event, err)
		}
		var payload struct {
			Facts map[string]string `json:"facts"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil || payload.Facts["Wave"] != "Pilot" {
			t.Errorf("%s: webhook = %s, %v; want the wave's facts", tc.event, raw, err)
		}
	}
	// A record of one event never describes the other.
	if _, err := dispatcher.notificationSourceDetails(ctx, MigrationWaveFinished, failed); err == nil {
		t.Error("a failure notice was read as a finished wave")
	}
}
