package audit

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestUbuntuSecurityUpdateAuditRecordsMatchSchemaContract(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	actor := uuid.New()
	runID := uuid.New()
	deviceID := uuid.New()
	obsID := uuid.New()
	agentUseID := uuid.New()

	cases := []struct {
		name      string
		fact      UbuntuSecurityUpdate
		wantEvent string
		wantActor bool
		wantKeys  map[string]any
	}{
		{
			name: "requested by user",
			fact: UbuntuSecurityUpdate{
				Event:         UbuntuSecurityUpdateRequested,
				Actor:         actor,
				RunID:         runID,
				DeviceID:      deviceID,
				ObservationID: obsID,
				PackageCount:  2,
				At:            now,
			},
			wantEvent: "ubuntu.security-update.requested",
			wantActor: true,
			wantKeys: map[string]any{
				"schemaVersion": float64(1),
				"deviceId":      deviceID.String(),
				"observationId": obsID.String(),
				"packageCount":  float64(2),
			},
		},
		{
			name: "requested by agent credential",
			fact: UbuntuSecurityUpdate{
				Event:         UbuntuSecurityUpdateRequested,
				Actor:         actor,
				RunID:         runID,
				DeviceID:      deviceID,
				ObservationID: obsID,
				PackageCount:  1,
				AgentUseID:    agentUseID,
				At:            now,
			},
			wantEvent: "ubuntu.security-update.requested",
			wantActor: true,
			wantKeys: map[string]any{
				"schemaVersion": float64(1),
				"deviceId":      deviceID.String(),
				"observationId": obsID.String(),
				"packageCount":  float64(1),
				"agentUseId":    agentUseID.String(),
			},
		},
		{
			name: "delivered",
			fact: UbuntuSecurityUpdate{
				Event:           UbuntuSecurityUpdateDelivered,
				RunID:           runID,
				DeviceID:        deviceID,
				SigningKeyEpoch: 3,
				At:              now,
			},
			wantEvent: "ubuntu.security-update.delivered",
			wantActor: false,
			wantKeys: map[string]any{
				"schemaVersion":   float64(1),
				"deviceId":        deviceID.String(),
				"signingKeyEpoch": float64(3),
			},
		},
		{
			name: "completed succeeded without refusalReason",
			fact: UbuntuSecurityUpdate{
				Event:    UbuntuSecurityUpdateCompleted,
				RunID:    runID,
				DeviceID: deviceID,
				Outcome:  "succeeded",
				At:       now,
			},
			wantEvent: "ubuntu.security-update.completed",
			wantActor: false,
			wantKeys: map[string]any{
				"schemaVersion": float64(1),
				"deviceId":      deviceID.String(),
				"outcome":       "succeeded",
			},
		},
		{
			name: "completed refused with refusalReason",
			fact: UbuntuSecurityUpdate{
				Event:         UbuntuSecurityUpdateCompleted,
				RunID:         runID,
				DeviceID:      deviceID,
				Outcome:       "refused",
				RefusalReason: "plan-changed",
				At:            now,
			},
			wantEvent: "ubuntu.security-update.completed",
			wantActor: false,
			wantKeys: map[string]any{
				"schemaVersion": float64(1),
				"deviceId":      deviceID.String(),
				"outcome":       "refused",
				"refusalReason": "plan-changed",
			},
		},
		{
			name: "cancelled by agent credential",
			fact: UbuntuSecurityUpdate{
				Event:      UbuntuSecurityUpdateCancelled,
				Actor:      actor,
				RunID:      runID,
				DeviceID:   deviceID,
				AgentUseID: agentUseID,
				At:         now,
			},
			wantEvent: "ubuntu.security-update.cancelled",
			wantActor: true,
			wantKeys: map[string]any{
				"schemaVersion": float64(1),
				"deviceId":      deviceID.String(),
				"agentUseId":    agentUseID.String(),
			},
		},
		{
			name: "closed requester-ended",
			fact: UbuntuSecurityUpdate{
				Event:    UbuntuSecurityUpdateClosed,
				RunID:    runID,
				DeviceID: deviceID,
				Reason:   UbuntuSecurityUpdateClosedReasonRequesterEnded,
				At:       now,
			},
			wantEvent: "ubuntu.security-update.closed",
			wantActor: false,
			wantKeys: map[string]any{
				"schemaVersion": float64(1),
				"deviceId":      deviceID.String(),
				"reason":        "requester-ended",
			},
		},
		{
			name: "expired window-expired",
			fact: UbuntuSecurityUpdate{
				Event:    UbuntuSecurityUpdateExpired,
				RunID:    runID,
				DeviceID: deviceID,
				Reason:   UbuntuSecurityUpdateExpiredReasonWindowExpired,
				At:       now,
			},
			wantEvent: "ubuntu.security-update.expired",
			wantActor: false,
			wantKeys: map[string]any{
				"schemaVersion": float64(1),
				"deviceId":      deviceID.String(),
				"reason":        "window-expired",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, err := tc.fact.record()
			if err != nil {
				t.Fatalf("record() error = %v", err)
			}
			if rec.eventType != tc.wantEvent {
				t.Fatalf("eventType = %q, want %q", rec.eventType, tc.wantEvent)
			}
			if rec.actor.Valid != tc.wantActor {
				t.Fatalf("actor.Valid = %v, want %v", rec.actor.Valid, tc.wantActor)
			}
			if rec.actorDevice.Valid {
				t.Fatal("actorDevice must be null")
			}
			if !rec.subject.Valid || uuid.UUID(rec.subject.Bytes) != runID {
				t.Fatalf("subject = %v, want %s", rec.subject, runID)
			}
			var got map[string]any
			if err := json.Unmarshal(rec.data, &got); err != nil {
				t.Fatalf("unmarshal data: %v", err)
			}
			if len(got) != len(tc.wantKeys) {
				t.Fatalf("data keys = %v, want %v", got, tc.wantKeys)
			}
			for k, want := range tc.wantKeys {
				if got[k] != want {
					t.Errorf("data[%q] = %#v, want %#v", k, got[k], want)
				}
			}
		})
	}
}

func TestUbuntuSecurityUpdateAuditRejectsInvalidFacts(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	actor := uuid.New()
	runID := uuid.New()
	deviceID := uuid.New()
	obsID := uuid.New()

	invalid := []struct {
		name string
		fact UbuntuSecurityUpdate
	}{
		{"requested without actor", UbuntuSecurityUpdate{Event: UbuntuSecurityUpdateRequested, RunID: runID, DeviceID: deviceID, ObservationID: obsID, PackageCount: 1, At: now}},
		{"requested zero packages", UbuntuSecurityUpdate{Event: UbuntuSecurityUpdateRequested, Actor: actor, RunID: runID, DeviceID: deviceID, ObservationID: obsID, PackageCount: 0, At: now}},
		{"delivered with actor", UbuntuSecurityUpdate{Event: UbuntuSecurityUpdateDelivered, Actor: actor, RunID: runID, DeviceID: deviceID, SigningKeyEpoch: 1, At: now}},
		{"completed refused without reason", UbuntuSecurityUpdate{Event: UbuntuSecurityUpdateCompleted, RunID: runID, DeviceID: deviceID, Outcome: "refused", At: now}},
		{"completed succeeded with reason", UbuntuSecurityUpdate{Event: UbuntuSecurityUpdateCompleted, RunID: runID, DeviceID: deviceID, Outcome: "succeeded", RefusalReason: "plan-changed", At: now}},
		{"cancelled without actor", UbuntuSecurityUpdate{Event: UbuntuSecurityUpdateCancelled, RunID: runID, DeviceID: deviceID, At: now}},
		{"closed wrong reason", UbuntuSecurityUpdate{Event: UbuntuSecurityUpdateClosed, RunID: runID, DeviceID: deviceID, Reason: "other", At: now}},
		{"expired wrong reason", UbuntuSecurityUpdate{Event: UbuntuSecurityUpdateExpired, RunID: runID, DeviceID: deviceID, Reason: "other", At: now}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.fact.record(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
