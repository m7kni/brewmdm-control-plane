package migrationwave

import (
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func (f *fixture) subscribe(t *testing.T, owner auth.Session) {
	t.Helper()
	sink := uuid.New()
	f.seed(t, `INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,clock_timestamp())`, sink, owner.UserID)
	f.seed(t, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at)
SELECT gen_random_uuid(),$1,event_type,$2,clock_timestamp() FROM notification_event_catalogue WHERE event_type LIKE 'mdm.migration-wave.%'`, sink, owner.UserID)
}

// notices lists what has been raised, oldest first, and whether an event for a
// subscriber went with it.
func (f *fixture) notices(t *testing.T) []string {
	t.Helper()
	rows, err := f.h.AdminPool().Query(t.Context(), `SELECT n.kind,n.newly_failed,n.waiting_devices,n.moved_devices,n.failed_devices,r.event_type IS NOT DISTINCT FROM 'mdm.migration-wave.'||n.kind
FROM mdm_migration_wave_notices n LEFT JOIN notification_event_records r ON r.id=n.id ORDER BY n.raised_at,n.kind`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	list := []string{}
	for rows.Next() {
		var kind string
		var newly, waiting, moved, failed int
		var sent bool
		if err := rows.Scan(&kind, &newly, &waiting, &moved, &failed, &sent); err != nil {
			t.Fatal(err)
		}
		list = append(list, fmt.Sprintf("%s new=%d waiting=%d moved=%d failed=%d sent=%t", kind, newly, waiting, moved, failed, sent))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return list
}

func TestAWaveNotifiesEachFailureAndItsFinishOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	want := []string{}
	pass := func(step string, raised ...string) {
		t.Helper()
		want = append(want, raised...)
		// The second pass sees no change.
		for range 2 {
			if err := f.service.RaiseNotices(ctx); err != nil {
				t.Fatalf("%s: %v", step, err)
			}
		}
		if got := f.notices(t); !slices.Equal(got, want) {
			t.Fatalf("%s: notices = %q, want %q", step, got, want)
		}
	}
	// Two enrolments with one serial number are a failure.
	fail := func(serial string) uuid.UUID {
		f.enrol(t, serial, false, "")
		return f.enrol(t, serial, false, "")
	}

	pass("no waves")
	wave := f.wave(t, owner, "Pilot")
	pass("an empty wave")
	f.enrol(t, "SYN1", false, "")
	second := fail("SYN2")
	if _, err := f.service.AddDevices(ctx, owner, wave.ID, entries("SYN1", "SYN2", "SYN3"), false); err != nil {
		t.Fatal(err)
	}
	pass("before anyone subscribes", "devices-failed new=1 waiting=1 moved=1 failed=1 sent=false")
	f.subscribe(t, owner)
	pass("a new subscription")

	fail("SYN3")
	pass("the last waiting device fails",
		"devices-failed new=1 waiting=0 moved=1 failed=2 sent=true", "finished new=0 waiting=0 moved=1 failed=2 sent=true")
	f.seed(t, `DELETE FROM mdm_enrolments WHERE id=$1`, second)
	pass("a failed device recovers")
	f.enrol(t, "SYN2", false, "")
	pass("it fails again", "devices-failed new=1 waiting=0 moved=1 failed=2 sent=true")

	if _, err := f.service.AddDevices(ctx, owner, wave.ID, entries("SYN4"), false); err != nil {
		t.Fatal(err)
	}
	pass("a device waits again")
	f.enrol(t, "SYN4", false, "")
	pass("the wave finishes again", "finished new=0 waiting=0 moved=2 failed=2 sent=true")

	if _, err := f.service.Close(ctx, owner, wave.ID); err != nil {
		t.Fatal(err)
	}
	pass("a closed wave")
	if left := f.scalar(t, `SELECT count(*)::text FROM mdm_migration_wave_failures`); left != "0" {
		t.Fatalf("a closed wave keeps %s failure rows, want none", left)
	}
}

func TestNodesTogetherRaiseEachNoticeOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	owner := f.session(t, "owner")
	f.subscribe(t, owner)
	f.enrol(t, "SYN1", false, "")
	f.enrol(t, "SYN1", false, "")
	f.wave(t, owner, "Pilot", "SYN1")
	failures := make(chan error, 4)
	var nodes sync.WaitGroup
	for range cap(failures) {
		nodes.Go(func() { failures <- f.service.RaiseNotices(t.Context()) })
	}
	nodes.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Error(err)
		}
	}
	want := []string{"devices-failed new=1 waiting=0 moved=0 failed=1 sent=true", "finished new=0 waiting=0 moved=0 failed=1 sent=true"}
	if got := f.notices(t); !slices.Equal(got, want) {
		t.Fatalf("notices = %q, want %q", got, want)
	}
}
