package audit

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAccessDecisionAuditConstructors(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	actor := uuid.New()
	requestID := uuid.New()
	target := uuid.New()
	assignment := uuid.New()
	approval := uuid.New()
	tokenUse := uuid.New()

	t.Run("access.plan.confirmed", func(t *testing.T) {
		entry, err := NewAccessPlanConfirmed(actor, now)
		if err != nil {
			t.Fatalf("NewAccessPlanConfirmed: %v", err)
		}
		rec, err := postgresEvent(entry)
		if err != nil {
			t.Fatalf("postgresEvent: %v", err)
		}
		if rec.eventType != string(AccessPlanConfirmed) || !rec.actor.Valid || rec.subject.Valid || string(rec.data) != `{}` {
			t.Fatalf("unexpected record: %+v data=%s", rec, rec.data)
		}
		if _, err := NewAccessPlanConfirmed(uuid.Nil, now); err == nil {
			t.Fatal("expected error for nil actor")
		}
	})

	t.Run("access.release.gains", func(t *testing.T) {
		entry, err := NewAccessReleaseGains("09", nil, now)
		if err != nil {
			t.Fatalf("NewAccessReleaseGains empty: %v", err)
		}
		rec, err := postgresEvent(entry)
		if err != nil {
			t.Fatalf("postgresEvent: %v", err)
		}
		if rec.eventType != string(AccessReleaseGains) || rec.actor.Valid || rec.subject.Valid {
			t.Fatalf("unexpected record: %+v", rec)
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.data, &payload); err != nil {
			t.Fatalf("unmarshal data: %v", err)
		}
		if payload["release"] != "09" {
			t.Fatalf("release = %v, want 09", payload["release"])
		}
		gains, ok := payload["gains"].([]any)
		if !ok || len(gains) != 0 {
			t.Fatalf("gains = %#v, want empty JSON array", payload["gains"])
		}
		if _, err := NewAccessReleaseGains("08", nil, now); err == nil {
			t.Fatal("expected error for unsupported release 08")
		}
		if _, err := NewAccessReleaseGains("10", []AccessReleaseGain{{UserID: uuid.Nil}}, now); err == nil {
			t.Fatal("expected error for nil userId gain")
		}
	})

	t.Run("multiple role gains", func(t *testing.T) {
		roles := []string{"operator", "auditor"}
		entry, err := NewAccessReleaseGains("09", []AccessReleaseGain{{UserID: actor, AddedRoles: roles}}, now)
		if err != nil {
			t.Fatal(err)
		}
		roles[0] = "changed after capture"
		rec, err := postgresEvent(entry)
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			Release string              `json:"release"`
			Gains   []AccessReleaseGain `json:"gains"`
		}
		if err := json.Unmarshal(rec.data, &payload); err != nil {
			t.Fatal(err)
		}
		if rec.actor.Valid || rec.subject.Valid || payload.Release != "09" || len(payload.Gains) != 1 ||
			payload.Gains[0].UserID != actor || !slices.Equal(payload.Gains[0].AddedRoles, []string{"operator", "auditor"}) || len(payload.Gains[0].AddedCapabilities) != 0 {
			t.Fatalf("unexpected multiple role gains: %s", rec.data)
		}
	})

	t.Run("access.delivery.decision", func(t *testing.T) {
		entry, err := NewAccessDeliveryDecision(AccessDeliveryDecisionFact{
			Actor:      uuid.NullUUID{UUID: actor, Valid: true},
			RequestID:  requestID,
			Target:     target,
			Assignment: uuid.NullUUID{UUID: assignment, Valid: true},
			Approval:   uuid.NullUUID{UUID: approval, Valid: true},
			TokenUse:   uuid.NullUUID{UUID: tokenUse, Valid: true},
			Reason:     AccessDeliveryAllowed,
			At:         now,
		})
		if err != nil {
			t.Fatalf("NewAccessDeliveryDecision human: %v", err)
		}
		rec, err := postgresEvent(entry)
		if err != nil {
			t.Fatalf("postgresEvent: %v", err)
		}
		if rec.eventType != string(AccessDeliveryDecision) || !rec.actor.Valid || !rec.subject.Valid {
			t.Fatalf("unexpected record: %+v", rec)
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.data, &payload); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(payload) != 5 || payload["target"] != target.String() || payload["assignment"] != assignment.String() ||
			payload["approval"] != approval.String() || payload["tokenUse"] != tokenUse.String() || payload["reason"] != "allowed" {
			t.Fatalf("unexpected payload: %s", rec.data)
		}

		// System job has null actor and must have null assignment.
		sysEntry, err := NewAccessDeliveryDecision(AccessDeliveryDecisionFact{
			RequestID: requestID,
			Target:    target,
			Reason:    AccessDeliveryScopeEnded,
			At:        now,
		})
		if err != nil {
			t.Fatalf("NewAccessDeliveryDecision system: %v", err)
		}
		sysRec, err := postgresEvent(sysEntry)
		if err != nil {
			t.Fatalf("postgresEvent system: %v", err)
		}
		if sysRec.actor.Valid {
			t.Fatal("system decision must have null actor")
		}
		if _, err := NewAccessDeliveryDecision(AccessDeliveryDecisionFact{
			RequestID:  requestID,
			Target:     target,
			Assignment: uuid.NullUUID{UUID: assignment, Valid: true},
			Reason:     AccessDeliveryAllowed,
			At:         now,
		}); err == nil {
			t.Fatal("expected error when actor is null but assignment is non-null")
		}
		if _, err := NewAccessDeliveryDecision(AccessDeliveryDecisionFact{
			RequestID: requestID,
			Target:    target,
			Reason:    "unknown-reason",
			At:        now,
		}); err == nil {
			t.Fatal("expected error for unknown reason")
		}
	})
}
