//go:build !no_testdb

package command

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

// The first answer that settles a command is its current result. A contrary
// answer that arrives afterwards is kept in the history and replaces nothing:
// posture, groups and the device record read the current result beside the
// queue state, so replacing it would withdraw facts the device did report.
func TestLateContraryAnswerKeepsTheSettledResult(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	enrolment := seedQueueEnrolment(ctx, t, h, "settled-result")
	now := time.Now().UTC().Truncate(time.Microsecond)
	queue := NewPostgresQueue(pool)
	queue.now = func() time.Time { return now }

	fetch := func(t *testing.T) string {
		t.Helper()
		commandUUID := uuid.NewString()
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "ProfileList", Raw: []byte("list " + commandUUID), ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != commandUUID {
			t.Fatalf("fetch %s: %+v err=%v", commandUUID, reply.Command, err)
		}
		return commandUUID
	}
	answer := func(t *testing.T, commandUUID, status string) {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": status, "UDID": "settled-result"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: status, Raw: raw}); err != nil {
			t.Fatalf("answer %s = %v", status, err)
		}
	}
	stored := func(t *testing.T, commandUUID string) (state, result string, answeredAt time.Time, history []string) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT q.state,r.status,r.received_at,
			ARRAY(SELECT e.status::text FROM mdm_command_result_history e WHERE e.queue_id=q.id)
			FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_command_results r ON r.queue_id=q.id
			WHERE c.command_uuid=$1`, commandUUID).Scan(&state, &result, &answeredAt, &history); err != nil {
			t.Fatal(err)
		}
		return state, result, answeredAt, history
	}

	for _, tc := range []struct {
		settled, late string
		state         State
	}{
		{"Acknowledged", "NotNow", StateAcknowledged},
		{"Acknowledged", "Error", StateAcknowledged},
		{"Acknowledged", "CommandFormatError", StateAcknowledged},
		{"Error", "NotNow", StateFailed},
		{"Error", "Acknowledged", StateFailed},
	} {
		t.Run(tc.settled+"-then-"+tc.late, func(t *testing.T) {
			commandUUID := fetch(t)
			answer(t, commandUUID, tc.settled)
			settledAt := now
			now = now.Add(time.Second)
			answer(t, commandUUID, tc.late)
			state, result, answeredAt, history := stored(t, commandUUID)
			if state != string(tc.state) || result != tc.settled || !answeredAt.Equal(settledAt) {
				t.Fatalf("queue=%s result=%s at %s; want %s/%s at %s", state, result, answeredAt, tc.state, tc.settled, settledAt)
			}
			if len(history) != 2 || !slices.Contains(history, tc.settled) || !slices.Contains(history, tc.late) {
				t.Fatalf("history=%v, want both answers", history)
			}
		})
	}

	// An answer that settles the command replaces the deferral before it.
	t.Run("NotNow-then-Acknowledged", func(t *testing.T) {
		commandUUID := fetch(t)
		answer(t, commandUUID, "NotNow")
		if state, result, _, _ := stored(t, commandUUID); state != string(StateQueued) || result != "NotNow" {
			t.Fatalf("deferred queue=%s result=%s", state, result)
		}
		if reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != commandUUID {
			t.Fatalf("re-offer: %+v err=%v", reply.Command, err)
		}
		answer(t, commandUUID, "Acknowledged")
		if state, result, _, _ := stored(t, commandUUID); state != string(StateAcknowledged) || result != "Acknowledged" {
			t.Fatalf("settled queue=%s result=%s", state, result)
		}
	})

	// A command that expired in flight has no result yet, so its late answer
	// is recorded although the entry stays parked.
	t.Run("parked-then-Acknowledged", func(t *testing.T) {
		commandUUID := fetch(t)
		now = now.Add(2 * time.Hour)
		if _, err := queue.ParkExpired(ctx); err != nil {
			t.Fatal(err)
		}
		answer(t, commandUUID, "Acknowledged")
		if state, result, _, _ := stored(t, commandUUID); state != string(StateParked) || result != "Acknowledged" {
			t.Fatalf("parked queue=%s result=%s", state, result)
		}
	})
}
