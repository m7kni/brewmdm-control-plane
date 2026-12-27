//go:build !no_testdb

package command

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

// A sink subscribed to the MDM command outcome events receives one event for
// each command that becomes terminal: completed for Acknowledged, failed for
// Error. NotNow is not an outcome, a repeated answer adds nothing, and nothing
// is recorded while no sink subscribes.
func TestMDMCommandOutcomePublishesOneEventPerTerminalChange(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	enrolment := seedQueueEnrolment(ctx, t, h, "outcome-events")
	queue := NewPostgresQueue(pool)
	drain, _ := newOutcomeDrain(t, pool)

	// send enqueues one command, has the device fetch it and answers it with
	// each status in turn. It returns the command's queue entry.
	send := func(statuses ...string) (string, uuid.UUID) {
		t.Helper()
		commandUUID := uuid.NewString()
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "Settings", Raw: []byte("settings " + commandUUID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		for _, status := range statuses {
			if reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != commandUUID {
				t.Fatalf("fetch %s: %+v err=%v", commandUUID, reply.Command, err)
			}
			raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": status, "UDID": "outcome-events"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: status, Raw: raw}); err != nil {
				t.Fatalf("answer %s %s: %v", commandUUID, status, err)
			}
		}
		var queueID uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT q.id FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, commandUUID).Scan(&queueID); err != nil {
			t.Fatal(err)
		}
		return commandUUID, queueID
	}
	type record struct {
		event, subjectKind, subjectID, relatedKind, relatedID string
		deliveries                                            int
	}
	records := func(queueID uuid.UUID) []record {
		t.Helper()
		// The outbox consumer fans an outcome out after the result commits.
		drain(ctx)
		rows, err := pool.Query(ctx, `SELECT r.event_type, r.subject_kind, r.subject_id::text, r.related_kind, r.related_id::text,
			(SELECT count(*) FROM notification_deliveries d WHERE d.event_record_id=r.id)
			FROM notification_event_records r WHERE r.id=$1`, queueID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []record
		for rows.Next() {
			var next record
			if err := rows.Scan(&next.event, &next.subjectKind, &next.subjectID, &next.relatedKind, &next.relatedID, &next.deliveries); err != nil {
				t.Fatal(err)
			}
			got = append(got, next)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}

	_, unsubscribed := send("Acknowledged")
	if got := records(unsubscribed); len(got) != 0 {
		t.Fatalf("an outcome nobody subscribes to left records %+v", got)
	}

	var owner, sink uuid.UUID
	if err := pool.QueryRow(ctx, `WITH person AS (INSERT INTO users(state) VALUES('active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO notification_sinks (id, kind, destination_source, created_by_user_id, created_at) VALUES (gen_random_uuid(), 'email', 'process-configuration', $1, clock_timestamp()) RETURNING id`, owner).Scan(&sink); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions (id, sink_id, event_type, created_by_user_id, created_at)
		SELECT gen_random_uuid(), $1, event_type, $2, clock_timestamp() FROM unnest(ARRAY['mdm.command.completed','mdm.command.failed']) AS event_type`, sink, owner); err != nil {
		t.Fatal(err)
	}

	completedUUID, completed := send("NotNow", "Acknowledged")
	want := record{event: "mdm.command.completed", subjectKind: "operation", subjectID: completedUUID, relatedKind: "enrolment", relatedID: enrolment.String(), deliveries: 1}
	if got := records(completed); len(got) != 1 || got[0] != want {
		t.Fatalf("acknowledged command records = %+v, want exactly %+v", got, want)
	}
	// The device repeats its answer: the command is already terminal.
	raw, err := plist.Marshal(map[string]any{"CommandUUID": completedUUID, "Status": "Acknowledged", "UDID": "outcome-events"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: completedUUID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	if got := records(completed); len(got) != 1 || got[0] != want {
		t.Fatalf("repeated answer changed the records to %+v", got)
	}

	failedUUID, failed := send("Error")
	want = record{event: "mdm.command.failed", subjectKind: "operation", subjectID: failedUUID, relatedKind: "enrolment", relatedID: enrolment.String(), deliveries: 1}
	if got := records(failed); len(got) != 1 || got[0] != want {
		t.Fatalf("refused command records = %+v, want exactly %+v", got, want)
	}
	var total int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_event_records`).Scan(&total); err != nil || total != 2 {
		t.Fatalf("event records = %d (%v), want one per terminal change", total, err)
	}
}
