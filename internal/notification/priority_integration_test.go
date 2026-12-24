package notification

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

func TestSecurityAlertOvertakesARoutineBacklog(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, EmergencyAccessUsed, MDMCommandCompleted)
	const backlog = 3
	for range backlog {
		h.recordOutcome(ctx, t, MDMCommandCompleted)
	}
	// Make every existing intent strictly earlier even on a coarse clock.
	if _, err := h.pool.Exec(ctx, `UPDATE outbox_events SET available_at=statement_timestamp()-interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	entry, err := audit.NewOIDCEmergencyUse(audit.OIDCEmergencySignedIn, h.user.String(), 1)
	auditID := h.append(ctx, t, entry, err)
	for range 2 {
		if processed, err := h.drainer.ProcessOne(ctx); err != nil || !processed {
			t.Fatalf("ProcessOne() = %t, %v", processed, err)
		}
	}
	accepted := h.receiver.accepted()
	if len(accepted) != 1 {
		t.Fatalf("fake receiver accepted %d deliveries after two claims, want the security alert", len(accepted))
	}
	h.assertEmergencyPayload(t, accepted[0], EmergencyAccessUsed, auditID)
	h.drain(ctx, t)
	if got := len(h.receiver.accepted()); got != backlog+1 {
		t.Fatalf("fake receiver accepted %d deliveries, want the alert and %d ordinary notifications", got, backlog)
	}
}

func TestOnlySecurityNotificationsAreUrgent(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, EmergencyAccessUsed, EndpointStoppedReporting, MDMCommandCompleted)
	for event, want := range map[EventType]bool{EmergencyAccessUsed: true, EndpointStoppedReporting: false, MDMCommandCompleted: false} {
		record, _, _ := h.recordOutcome(ctx, t, event)
		isUrgent := func(topic outbox.Topic) (urgent bool) {
			t.Helper()
			if err := h.pool.QueryRow(ctx, `SELECT urgent FROM outbox_events WHERE topic=$1 AND payload->>'eventRecordId'=$2`, topic.String(), record).Scan(&urgent); err != nil {
				t.Fatal(err)
			}
			return urgent
		}
		if got := isUrgent(outbox.TopicNotificationFanOutRequested); got != want {
			t.Errorf("%s fan-out urgent=%t, want %t", event, got, want)
		}
		if err := h.dispatcher.Dispatch(ctx, outbox.Delivery{Topic: outbox.TopicNotificationFanOutRequested, NotificationEventRecordID: record}); err != nil {
			t.Fatal(err)
		}
		if got := isUrgent(outbox.TopicNotificationDeliveryRequested); got != want {
			t.Errorf("%s delivery urgent=%t, want %t", event, got, want)
		}
	}
}

func TestUrgentAuditEventsAreTheSecurityNotifications(t *testing.T) {
	mapped := map[EventType]bool{}
	for auditEvent, event := range auditBridgeEventMappings {
		security := eventAdmission[event] == admitSecurity
		mapped[event] = mapped[event] || security
		if got := audit.UrgentEvent(auditEvent); got != security {
			t.Errorf("audit event %s urgent=%t, but it raises %s", auditEvent, got, event)
		}
	}
	for event, class := range eventAdmission {
		if class == admitSecurity && !mapped[event] {
			t.Errorf("no audit event raises the security notification %s", event)
		}
	}
}
