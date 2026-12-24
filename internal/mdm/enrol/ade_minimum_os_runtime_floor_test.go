package enrol

import (
	"context"
	"testing"
)

// An unreadable runtime floor (the source answers the empty unavailable
// value) refuses the check, so the handler answers 503 and the Mac retries;
// it never falls back to the product floor below an Owner's stored minimum.
func TestADEMinimumUnreadableRuntimeFloorRefusesInsteadOfAdmitting(t *testing.T) {
	g := &ADEMinimumOS{minimum: "27.0"}
	g.WithMinimumSource(func(context.Context) string { return "" })
	outcome, err := g.decide(context.Background(), adeMinimumObservation{product: "Mac14,2", osVersion: "27.0"})
	if err == nil || outcome.admit {
		t.Fatalf("unreadable floor = admit %t, %v; want an unavailable error", outcome.admit, err)
	}
}
