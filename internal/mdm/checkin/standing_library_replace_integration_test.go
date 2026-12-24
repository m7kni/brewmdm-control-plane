package checkin

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/micromdm/plist"
)

const standingReplaceIdentifier = "com.example.standing-replace"

// standingReplaceFixture is a standing all-devices Wi-Fi profile saved as
// library revision 1, with helpers to enrol devices, replace the file and read
// the library revision each device holds.
type standingReplaceFixture struct {
	enrol   func(channel string) uuid.UUID
	tick    func()
	held    func(enrolment uuid.UUID) int
	replace func(revision int, reinstall bool, key string)
	// withdraw marks the device's standing unit withdrawn, as the composer
	// leaves it: the unit row and its profile stay, the assignment is not desired.
	withdraw func(enrolment uuid.UUID)
}

func newStandingReplaceFixture(t *testing.T) standingReplaceFixture {
	t.Helper()
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	service, _, authoring, worker := checkoutReplayServices(t, f)
	owner := reenrolmentOwner(t, f)
	platform := "macos"
	if _, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{SelectorKind: "all-devices", Platform: &platform, DisplayName: "Standing replace", ProfileRaw: checkoutReplayProfile(t, standingReplaceIdentifier)}, "standing-replace-create"); err != nil {
		t.Fatal(err)
	}
	return standingReplaceFixture{
		enrol: func(channel string) uuid.UUID {
			t.Helper()
			transport, _ := issuedSignerTransport(t, f.h, f.server)
			requireSignedStatus(f.ctx, t, transport, raceAuthenticate(channel), 200)
			requireSignedStatus(f.ctx, t, transport, raceToken(t, channel, "standing"), 200)
			if _, err := pool.Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='14.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, channel); err != nil {
				t.Fatal(err)
			}
			var id uuid.UUID
			if err := pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled AND user_channel_id IS NULL`, channel).Scan(&id); err != nil {
				t.Fatal(err)
			}
			return id
		},
		tick: func() {
			t.Helper()
			for range 2 {
				if err := worker.Tick(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
		},
		// The library revision number of the file a device's unit holds.
		held: func(enrolment uuid.UUID) int {
			t.Helper()
			var revision int
			if err := pool.QueryRow(f.ctx, `SELECT r.revision FROM mdm_layer_units u JOIN mdm_profile_library_revisions r ON r.profile_id=u.profile_id
WHERE u.enrolment_id=$1 AND u.compile_unit=$2`, enrolment, "opaque:"+standingReplaceIdentifier).Scan(&revision); err != nil {
				t.Fatalf("enrolment %s holds no library file for the standing profile: %v", enrolment, err)
			}
			return revision
		},
		withdraw: func(enrolment uuid.UUID) {
			t.Helper()
			if tag, err := pool.Exec(f.ctx, `UPDATE mdm_profile_assignments a SET desired_present=false,desired_profile_id=NULL
FROM mdm_layer_units u WHERE u.profile_assignment_id=a.id AND u.enrolment_id=$1 AND u.compile_unit=$2`, enrolment, "opaque:"+standingReplaceIdentifier); err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("withdraw the standing unit: %v", err)
			}
			// Withdrawal is a composition result, and the device is composed again
			// when anything next touches it.
			if _, err := pool.Exec(f.ctx, `UPDATE mdm_layer_device_state SET dirty_seq=dirty_seq+1,updated_at=clock_timestamp() WHERE enrolment_id=$1`, enrolment); err != nil {
				t.Fatal(err)
			}
		},
		replace: func(revision int, reinstall bool, key string) {
			t.Helper()
			var library uuid.UUID
			if err := pool.QueryRow(f.ctx, `SELECT profile_id FROM mdm_profile_library_revisions WHERE profile_identifier=$1 AND revision=1`, standingReplaceIdentifier).Scan(&library); err != nil {
				t.Fatal(err)
			}
			raw := checkoutReplayProfile(t, standingReplaceIdentifier)
			var envelope struct{ PayloadUUID string }
			if err := plist.Unmarshal(raw, &envelope); err != nil {
				t.Fatal(err)
			}
			replaced, err := service.Replace(f.ctx, owner, library.String(), raw, revision, reinstall, key)
			if err != nil || replaced.Revision != revision+1 || replaced.Reinstall != reinstall {
				t.Fatalf("replace after revision %d (reinstall=%t): %+v %v", revision, reinstall, replaced, err)
			}
		},
	}
}

// A new-only replace of a library profile that a standing assignment pins
// reaches devices that enrol afterwards, and leaves devices that already hold
// the earlier revision on it.
// #2888
func TestStandingNewOnlyReplaceServesNewDevicesAndKeepsExisting(t *testing.T) {
	s := newStandingReplaceFixture(t)
	existing := s.enrol("fixture-standing-replace-existing")
	s.tick()
	if got := s.held(existing); got != 1 {
		t.Fatalf("existing device holds revision %d, want 1", got)
	}
	s.replace(1, false, "standing-replace-new-only")
	later := s.enrol("fixture-standing-replace-later")
	s.tick()
	if got := s.held(later); got != 2 {
		t.Fatalf("a device enrolling after a new-only replace holds revision %d, want 2", got)
	}
	if got := s.held(existing); got != 1 {
		t.Fatalf("a new-only replace moved an existing device to revision %d, want 1", got)
	}
}

// A device whose standing unit was withdrawn holds nothing, so it receives the
// latest revision when the standing profile returns.
// #2888
func TestStandingNewOnlyReplaceTreatsAWithdrawnUnitAsNotHeld(t *testing.T) {
	s := newStandingReplaceFixture(t)
	device := s.enrol("fixture-standing-withdrawn")
	s.tick()
	if got := s.held(device); got != 1 {
		t.Fatalf("device holds revision %d, want 1", got)
	}
	s.replace(1, false, "standing-withdrawn-two")
	s.withdraw(device)
	s.tick()
	if got := s.held(device); got != 2 {
		t.Fatalf("a device whose unit was withdrawn holds revision %d after redelivery, want 2", got)
	}
}

// A reinstall revision moves every device up to it without any re-pin of the
// standing assignment, and a new-only revision after it again reaches only
// devices that hold nothing. Nothing returns a device to the stale pin.
// #2888
func TestStandingReinstallReplaceDoesNotNeedARepin(t *testing.T) {
	s := newStandingReplaceFixture(t)
	existing := s.enrol("fixture-standing-reinstall-existing")
	s.tick()
	s.replace(1, false, "standing-reinstall-two")
	later := s.enrol("fixture-standing-reinstall-later")
	s.tick()
	if got := s.held(later); got != 2 {
		t.Fatalf("a device enrolling after a new-only replace holds revision %d, want 2", got)
	}
	s.replace(2, true, "standing-reinstall-three")
	s.tick()
	for name, device := range map[string]uuid.UUID{"existing": existing, "later": later} {
		if got := s.held(device); got != 3 {
			t.Fatalf("the %s device holds revision %d after a reinstall replace, want 3", name, got)
		}
	}
	s.replace(3, false, "standing-reinstall-four")
	newest := s.enrol("fixture-standing-reinstall-newest")
	s.tick()
	if got := s.held(newest); got != 4 {
		t.Fatalf("a device enrolling after a later new-only replace holds revision %d, want 4", got)
	}
	for name, device := range map[string]uuid.UUID{"existing": existing, "later": later} {
		if got := s.held(device); got != 3 {
			t.Fatalf("the %s device holds revision %d after a new-only replace, want 3", name, got)
		}
	}
}
