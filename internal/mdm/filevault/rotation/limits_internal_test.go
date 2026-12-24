package rotation

import "testing"

// The shipped retry spacing never lets a scheduled retry overlap the
// attempt before it, which lives for CommandTTL.
func TestScheduleRetrySpacingCoversTheCommandLifetime(t *testing.T) {
	limits, err := scheduleLimits()
	if err != nil {
		t.Fatal(err)
	}
	if limits.Retry() < CommandTTL {
		t.Fatalf("retry %s < command TTL %s", limits.Retry(), CommandTTL)
	}
}
