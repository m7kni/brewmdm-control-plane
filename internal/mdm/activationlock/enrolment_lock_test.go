package activationlock

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// A device is claimed until its request ends, and one that failed waits longer
// each time. The wait stays short enough for the shortest useful hold, and a
// new enrolment of the device does not inherit it.
func TestEnrolmentLockTriesClaimAndPaceEachDevice(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	tries := newEnrolmentLockTries()
	tries.now = func() time.Time { return now }
	device := enrolmentLockCandidate{Enrolment: uuid.New(), StartedAt: now}
	other := enrolmentLockCandidate{Enrolment: uuid.New(), StartedAt: now}
	for failures, wait := range []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute} {
		if !tries.begin(device) {
			t.Fatalf("after %d failures the device was refused when it was due", failures)
		}
		if tries.begin(device) {
			t.Fatal("a device was claimed twice")
		}
		tries.end(device, true)
		now = now.Add(wait - time.Nanosecond)
		if tries.begin(device) {
			t.Fatalf("after %d failures the device was tried again before %s", failures+1, wait)
		}
		if !tries.begin(other) {
			t.Fatal("one device's failure held another back")
		}
		tries.end(other, false)
		now = now.Add(time.Nanosecond)
	}
	if !tries.begin(device) {
		t.Fatal("the device was not due after its longest wait")
	}
	tries.end(device, true)
	again := device
	again.StartedAt = now
	if !tries.begin(again) {
		t.Fatal("a new enrolment waited for the failures of the last one")
	}
	tries.forgetIdle()
	if tries.begin(again) {
		t.Fatal("a running request was forgotten")
	}
	tries.end(again, true)
	now = now.Add(time.Hour)
	tries.forgetIdle()
	if len(tries.devices) != 0 {
		t.Fatal("a device that no longer waits was kept")
	}
}
