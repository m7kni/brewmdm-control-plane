//go:build !no_testdb

package command

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func TestStorageRefreshRefusesReplayedDisableLostModeAcknowledgement(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startCommandSchema(t)
	pool := h.ApplicationPool()
	const channel = "storage-replay-iphone"
	enrolment := seedQueueEnrolment(ctx, t, h, channel)
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET platform='ios', model_family='iPhone', operating_system='iOS', os_version='26.0' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, enrolment, mdmschema.AppleAccessRightBits["AllowQueryDeviceInformation"]); err != nil {
		t.Fatal(err)
	}

	const cadence = time.Hour
	now := time.Now().UTC().Truncate(time.Microsecond)
	queue := NewPostgresQueue(pool)
	queue.now = func() time.Time { return now }
	report := func(commandUUID, status string, attributes map[string]any) {
		t.Helper()
		body := map[string]any{"CommandUUID": commandUUID, "Status": status, "UDID": channel}
		for key, value := range attributes {
			body[key] = value
		}
		raw, err := plist.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: status, Raw: raw}); err != nil {
			t.Fatalf("report %s: %v", status, err)
		}
	}
	offer := func(kind string) string {
		t.Helper()
		id := uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": kind}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: id, RequestType: kind, Raw: raw, ExpiresAt: now.Add(4 * cadence)}); err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != id {
			t.Fatalf("offer %s: %+v, err=%v", kind, reply.Command, err)
		}
		return id
	}

	olderExit := offer("DisableLostMode")
	report(olderExit, "Acknowledged", nil)
	settledAt := now
	now = now.Add(time.Minute)
	refused := offer("DeviceInformation")
	report(refused, "Error", map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": LostModeErrorCode, "ErrorDomain": "MCMDMErrorDomain"}}})
	parkedAt := now
	assertPark := func() {
		t.Helper()
		var state, reason string
		var at time.Time
		err := pool.QueryRow(ctx, `SELECT q.state,q.park_reason,q.parked_at
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, refused).Scan(&state, &reason, &at)
		if err != nil || state != "parked" || reason != LostModeParkReason || !at.Equal(parkedAt) {
			t.Fatalf("DeviceInformation park = %q/%q at %v; err=%v", state, reason, at, err)
		}
	}
	assertPark()

	now = now.Add(2 * cadence) // Past the normal DeviceInformation dedupe window.
	report(olderExit, "Acknowledged", nil)
	var terminalAt, receivedAt time.Time
	var state, status string
	if err := pool.QueryRow(ctx, `SELECT q.state,q.updated_at,r.status,r.received_at
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_command_results r ON r.queue_id=q.id
 WHERE c.command_uuid=$1`, olderExit).Scan(&state, &terminalAt, &status, &receivedAt); err != nil {
		t.Fatal(err)
	}
	if state != "acknowledged" || status != "Acknowledged" || !terminalAt.Equal(settledAt) || !receivedAt.Equal(now) {
		t.Fatalf("replay witness = %q/%q settled %v received %v; want acknowledged/Acknowledged settled %v received %v",
			state, status, terminalAt, receivedAt, settledAt, now)
	}
	if queued, err := inventory.EnqueueScheduledDeviceInformation(ctx, pool, enrolment, now, cadence); err != nil || queued {
		t.Fatalf("replay admitted a storage refresh: queued=%v, err=%v", queued, err)
	}
	assertPark()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&count); err != nil || count != 2 {
		t.Fatalf("queue count = %d, want 2; err=%v", count, err)
	}
}
