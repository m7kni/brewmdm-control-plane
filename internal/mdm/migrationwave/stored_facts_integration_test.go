package migrationwave

import (
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Apple can answer a detail read without saying whether the device can migrate.
// That is not a no: a no tells the administrator to erase or enrol by hand.
func TestWaveKeepsAnUnreportedCapabilityUnknown(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	f.seed(t, `INSERT INTO apple_business_sync_state(singleton,pass_generation,listing_complete_generation,listing_completed_at,linkage_server_id,linkage_complete_generation,linkage_completed_at) VALUES(true,5,5,now()-interval '1 hour',$1,5,now())`, fixtureServer)
	wave := f.wave(t, owner, "Pilot", "INCAPABLE", "UNREPORTED")
	for serial, capable := range map[string]any{"INCAPABLE": false, "UNREPORTED": nil} {
		f.org(t, serial, 5, false, nil, nil)
		f.seed(t, `UPDATE apple_business_org_devices SET migration_capable=$2 WHERE serial_number=$1`, serial, capable)
	}

	page, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Reason{}
	for _, device := range page.Devices {
		got[device.SerialNumber] = device.Reason
		if device.AppleObservedAt == nil {
			t.Errorf("%s: no Apple observation, want the detail read's", device.SerialNumber)
		}
	}
	if want := map[string]Reason{"INCAPABLE": ReasonNotEligible, "UNREPORTED": ReasonAppleStateUnknown}; !reflect.DeepEqual(got, want) {
		t.Errorf("reasons = %v, want %v", got, want)
	}
	detail, err := f.service.Read(ctx, owner, wave.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Schedulable{Unavailable: 2, Obstacles: []ObstacleCount{{ObstacleAppleStateUnknown, 1}, {ObstacleNotEligible, 1}}}); !reflect.DeepEqual(detail.Readiness.Schedulable, want) {
		t.Errorf("schedulable = %+v, want %+v", detail.Readiness.Schedulable, want)
	}
}

// A device that was enrolled here before keeps its enrolment row, and with it
// the date of its first enrolment. It moved when the migration was activated.
func TestWaveDatesAManagedMigrationByItsActivation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	wave := f.wave(t, owner, "Pilot", "HAND", "RETURNED")
	first, activated := time.Date(2025, 3, 1, 9, 0, 0, 0, time.UTC), time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	returned, hand := f.enrol(t, "RETURNED", true, SetupHeld), f.enrol(t, "HAND", false, "")
	f.seed(t, `UPDATE mdm_enrolments SET created_at=$1 WHERE id=ANY($2::uuid[])`, first, []uuid.UUID{returned, hand})
	f.seed(t, `UPDATE mdm_ade_managed_migrations SET activated_at=$1 WHERE enrolment_id=$2`, activated, returned)

	page, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{})
	if err != nil || len(page.Devices) != 2 {
		t.Fatalf("devices = %+v, %v", page, err)
	}
	for index, want := range []time.Time{first, activated} {
		if device := page.Devices[index]; device.MovedAt == nil || !device.MovedAt.Equal(want) {
			t.Errorf("%s moved at %v, want %v", device.SerialNumber, device.MovedAt, want)
		}
	}
}
