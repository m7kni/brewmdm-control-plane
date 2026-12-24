//go:build !no_testdb

package command

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestNotNowRequeueLeavesNoPushWake(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	id := seedQueueEnrolment(ctx, t, h, "notnow-device")
	queue := NewPostgresQueue(h.ApplicationPool())
	enqueue := func() string {
		t.Helper()
		commandID := uuid.NewString()
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "DeviceInformation", Raw: []byte(commandID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return commandID
	}
	assertWake := func(want int) {
		t.Helper()
		var count int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1`, id).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Fatalf("push wake count = %d, want %d", count, want)
		}
	}
	first := enqueue()
	assertWake(1)
	if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	reply, err := queue.ReportAndNext(ctx, id, Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID != first {
		t.Fatalf("idle reply = %#v, error = %v", reply, err)
	}
	reply, err = queue.ReportAndNext(ctx, id, Result{Status: "NotNow", CommandUUID: first, Raw: []byte("not now")})
	if err != nil || !reply.EndSession || len(reply.Body) != 0 {
		t.Fatalf("NotNow reply = %#v, error = %v", reply, err)
	}
	var state string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.command_uuid=$2`, id, first).Scan(&state); err != nil || state != "queued" {
		t.Fatalf("queue state = %q, error = %v", state, err)
	}
	assertWake(0)
	enqueue()
	assertWake(1)
}

// A NotNow for a command that expired while in flight must not swallow the
// wake for work that is still deliverable behind it, while a live deferred
// head with work queued behind it still leaves no wake.
func TestNotNowWakeFollowsTheLiveHead(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		expireHead bool
		wantWake   int
	}{
		{name: "live deferred head with queued work behind it", wantWake: 0},
		{name: "expired in-flight command with deliverable work behind it", expireHead: true, wantWake: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := startCommandSchema(t)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			id := seedQueueEnrolment(ctx, t, h, "notnow-live-head-device")
			queue := NewPostgresQueue(h.ApplicationPool())
			enqueue := func(ttl time.Duration) string {
				t.Helper()
				commandID := uuid.NewString()
				if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "DeviceInformation", Raw: []byte(commandID), ExpiresAt: time.Now().Add(ttl)}); err != nil {
					t.Fatal(err)
				}
				return commandID
			}
			first := enqueue(time.Hour)
			enqueue(3 * time.Hour)
			reply, err := queue.ReportAndNext(ctx, id, Result{Status: "Idle"})
			if err != nil || reply.Command == nil || reply.Command.UUID != first {
				t.Fatalf("idle reply = %#v, error = %v", reply, err)
			}
			// The dispatcher consumed its wake when it pushed the device.
			if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, id); err != nil {
				t.Fatal(err)
			}
			if tc.expireHead {
				// Two hours on, the first command has expired while in flight and the
				// second, with a three hour life, is still deliverable.
				queue.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
			}
			reply, err = queue.ReportAndNext(ctx, id, Result{Status: "NotNow", CommandUUID: first, Raw: []byte("not now")})
			if err != nil || !reply.EndSession || len(reply.Body) != 0 {
				t.Fatalf("NotNow reply = %#v, error = %v", reply, err)
			}
			var count int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1`, id).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != tc.wantWake {
				t.Fatalf("push wake count = %d, want %d", count, tc.wantWake)
			}
		})
	}
}

// Work arriving during a poll is newer than the push that prompted it.
// If NotNow suppresses its wake, expiry must give that work its own push.
func TestExpirySweepWakesWorkBehindDeferredCommand(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	f := newPriorityFixture(ctx, t, startPriorityHarness(ctx, t), "sweep-after-deferral")
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.queue.now = func() time.Time { return now }
	enqueue := func(ttl time.Duration) string {
		t.Helper()
		id := uuid.NewString()
		if err := f.queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: f.id, UUID: id, RequestType: "ProfileList", Raw: []byte(id), ExpiresAt: now.Add(ttl)}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := enqueue(2 * time.Hour)
	f.clearWake()
	f.pollExpect(first)
	early := enqueue(time.Hour)
	next := enqueue(3 * time.Hour)
	f.deferCommand(first)
	if f.wakes() != 0 {
		t.Fatal("deferred head still has a push")
	}

	maintenance := NewPostgresQueue(f.queue.Pool())
	maintenance.now = f.queue.now
	sweep := func(want string) {
		t.Helper()
		now = now.Add(time.Hour)
		alarms, err := maintenance.ParkExpired(ctx)
		if err != nil || len(alarms) != 1 || alarms[0].CommandUUID != want {
			t.Fatalf("expiry alarms = %+v, err = %v, want %s", alarms, err, want)
		}
	}
	sweep(early)
	if f.wakes() != 0 {
		t.Fatal("expiry behind a live deferred head repeated its push")
	}
	sweep(first)
	if f.wakes() != 1 {
		t.Fatal("no push for the next command after the deferred head expired")
	}
	f.pollExpect(next)
}
