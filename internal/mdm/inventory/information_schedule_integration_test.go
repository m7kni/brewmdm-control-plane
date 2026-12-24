package inventory

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func TestScheduledDeviceInformationRequestsStorage(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startCurrentSchema(t)
	pool := h.ApplicationPool()
	const cadence = time.Hour
	right := mdmschema.AppleAccessRightBits["AllowQueryDeviceInformation"]
	now := time.Now().UTC()
	request := func(t *testing.T, id uuid.UUID, at time.Time, want bool) {
		t.Helper()
		if queued, err := EnqueueScheduledDeviceInformation(ctx, pool, id, at, cadence); err != nil || queued != want {
			t.Fatalf("queued = %v, want %v; err = %v", queued, want, err)
		}
	}
	count := func(t *testing.T, id uuid.UUID, want int) {
		t.Helper()
		var got int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, id).Scan(&got); err != nil || got != want {
			t.Fatalf("queue count = %d, want %d; err = %v", got, want, err)
		}
	}

	for _, target := range []struct{ name, platform, kind string }{
		{"mac", "macos", "device"},
		{"iphone", "ios", "device"},
		{"user-enrolled-iphone", "ios", "user-enrollment-device"},
	} {
		t.Run(target.name, func(t *testing.T) {
			id := seedCertificateEnrolment(ctx, t, h, "storage-"+target.name, target.platform, target.kind, true, right)
			request(t, id, now, true)
			var raw []byte
			if err := pool.QueryRow(ctx, `SELECT c.raw_payload FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='DeviceInformation'`, id).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var wire struct {
				Command struct {
					RequestType string
					Queries     []string
				}
			}
			if err := plist.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			if wire.Command.RequestType != "DeviceInformation" {
				t.Fatalf("unexpected command: %+v", wire.Command)
			}
			// Retain other DeviceInformation facts when the next reply replaces them.
			for _, key := range []string{"DeviceCapacity", "AvailableDeviceCapacity", "DeviceName", "OSVersion"} {
				if !slices.Contains(wire.Command.Queries, key) {
					t.Errorf("DeviceInformation omitted %s: %v", key, wire.Command.Queries)
				}
			}
			if slices.Contains(wire.Command.Queries, "ServiceSubscriptions") {
				t.Error("capacity refresh acquired network information without its issued right")
			}

			var recorded bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_inventory_facts WHERE enrolment_id=$1)`, id).Scan(&recorded); err != nil || recorded {
				t.Fatalf("queueing alone recorded facts = %v; err = %v", recorded, err)
			}

			request(t, id, now.Add(2*cadence), false) // Open, even beyond cadence.
			if _, err := pool.Exec(ctx, `UPDATE mdm_enrolment_queue SET state='failed' WHERE enrolment_id=$1`, id); err != nil {
				t.Fatal(err)
			}
			request(t, id, now.Add(cadence/2), false) // Closed, but asked recently.
			count(t, id, 1)
			request(t, id, now.Add(2*cadence), true)
			count(t, id, 2)
		})
	}

	t.Run("not admitted", func(t *testing.T) {
		withoutRight := seedCertificateEnrolment(ctx, t, h, "storage-no-right", "macos", "device", true, 0)
		disabled := seedCertificateEnrolment(ctx, t, h, "storage-disabled", "ios", "device", false, right)
		legacyMac := seedCertificateEnrolment(ctx, t, h, "storage-legacy-mac", "macos", "device", true, right)
		unknownMac := seedCertificateEnrolment(ctx, t, h, "storage-unknown-mac", "macos", "device", true, right)
		if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET os_version=CASE WHEN device_channel_id='storage-legacy-mac' THEN '11.7' END
 WHERE device_channel_id IN ('storage-legacy-mac', 'storage-unknown-mac')`); err != nil {
			t.Fatal(err)
		}
		for _, id := range []uuid.UUID{withoutRight, disabled, legacyMac, unknownMac, uuid.New()} {
			request(t, id, now, false)
			count(t, id, 0)
		}
	})

	t.Run("DeviceLocation_ACK_does_not_clear_iOS_Lost_Mode_park", func(t *testing.T) {
		id := seedCertificateEnrolment(ctx, t, h, "storage-lost", "ios", "device", true, right)
		request(t, id, now, true)
		exec := func(sql string, args ...any) {
			t.Helper()
			if _, err := pool.Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec(`UPDATE mdm_enrolment_queue SET state='parked', parked_at=$2, park_reason='lost-mode' WHERE enrolment_id=$1`, id, now)
		exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload,received_at)
 SELECT id,enrolment_id,command_id,'Error','synthetic refusal',$2 FROM mdm_enrolment_queue WHERE enrolment_id=$1`, id, now)
		acknowledge := func(kind string, position int, receivedAt time.Time) {
			t.Helper()
			commandID, queueID := uuid.New(), uuid.New()
			exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,'command',$4)`, commandID, uuid.NewString(), kind, now.Add(commandTTL))
			exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,updated_at) VALUES($1,$2,$3,$4,'acknowledged',$5)`, queueID, id, commandID, position, receivedAt)
			exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload,received_at) VALUES($1,$2,$3,'Acknowledged','result',$4)`, queueID, id, commandID, receivedAt)
		}
		// No IsMDMLostModeEnabled fact is needed: the refusal itself is the
		// witness, and location acknowledgements are possible in iOS Lost Mode.
		request(t, id, now.Add(2*cadence), false)
		acknowledge("DeviceLocation", 2, now.Add(time.Minute))
		request(t, id, now.Add(2*cadence), false)
		count(t, id, 2)
		for _, want := range []struct{ kind, state, reason, status string }{
			{"DeviceInformation", "parked", "lost-mode", "Error"},
			{"DeviceLocation", "acknowledged", "", "Acknowledged"},
		} {
			var state, reason, status string
			err := pool.QueryRow(ctx, `SELECT q.state,COALESCE(q.park_reason,''),r.status
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 JOIN mdm_command_results r ON r.queue_id=q.id AND r.enrolment_id=q.enrolment_id AND r.command_id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type=$2`, id, want.kind).Scan(&state, &reason, &status)
			if err != nil || state != want.state || reason != want.reason || status != want.status {
				t.Errorf("%s queue state/reason/result = %q/%q/%q, want %q/%q/%q; err = %v",
					want.kind, state, reason, status, want.state, want.reason, want.status, err)
			}
		}
		acknowledge("DisableLostMode", 3, now.Add(2*time.Minute))
		request(t, id, now.Add(2*cadence), true)
		count(t, id, 4)
	})
}
