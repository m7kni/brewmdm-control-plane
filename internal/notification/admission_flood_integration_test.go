package notification

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// fillRateWindows makes this minute and the next two already hold the given
// number of admitted deliveries, so a test cannot cross into a fresh window.
func fillRateWindows(ctx context.Context, t *testing.T, pool *pgxpool.Pool, admitted int) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO notification_delivery_rate_windows(window_started_at,delivered_count)
		SELECT date_trunc('minute',clock_timestamp())+step*interval '1 minute',$1 FROM generate_series(0,2) AS step
		ON CONFLICT (window_started_at) DO UPDATE SET delivered_count=EXCLUDED.delivered_count`, admitted); err != nil {
		t.Fatal(err)
	}
}

// publishOutcome publishes one event and reports whether it was admitted or
// left a rate drop receipt. It must do exactly one of the two.
func publishOutcome(ctx context.Context, t *testing.T, h *emergencyHarness, event EventType) (admitted bool) {
	t.Helper()
	record := uuid.NewString()
	if err := h.service.Publish(ctx, event, record); err != nil {
		t.Fatal(err)
	}
	deliveries := h.count(ctx, t, "SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1", record)
	drops := h.count(ctx, t, "SELECT count(*) FROM notification_delivery_rate_drops WHERE event_record_id=$1", record)
	if deliveries+drops != 1 {
		t.Fatalf("%s left deliveries=%d drops=%d, want exactly one receipt", event, deliveries, drops)
	}
	return deliveries == 1
}

// Routine MDM command outcomes used the whole minute. The emergency access
// alert still reaches its webhook through the real audit bridge and drainer,
// and an alarm is still admitted.
func TestRoutineFloodNeverDropsASecurityOrAlarmEvent(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, EmergencyAccessUsed, MDMCommandCompleted, MDMEnrolmentInactive)
	fillRateWindows(ctx, t, h.pool, fleetDeliveryLimitPerMinute)
	if publishOutcome(ctx, t, h, MDMCommandCompleted) {
		t.Fatal("a routine event was admitted past the routine bound")
	}
	entry, err := audit.NewOIDCEmergencyUse(audit.OIDCEmergencySignedIn, h.user.String(), 1)
	auditID := h.append(ctx, t, entry, err)
	h.drain(ctx, t)
	if got := h.count(ctx, t, "SELECT count(*) FROM notification_delivery_rate_drops WHERE event_record_id=$1", auditID); got != 0 {
		t.Fatalf("the emergency access alert was dropped by routine volume: %d receipts", got)
	}
	accepted := h.receiver.accepted()
	if len(accepted) != 1 {
		t.Fatalf("receiver accepted %d deliveries, want the emergency access alert", len(accepted))
	}
	h.assertEmergencyPayload(t, accepted[0], EmergencyAccessUsed, auditID)
	if !publishOutcome(ctx, t, h, MDMEnrolmentInactive) {
		t.Fatal("an alarm was dropped by routine volume")
	}
}
