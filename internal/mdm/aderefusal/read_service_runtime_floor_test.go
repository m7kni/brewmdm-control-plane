package aderefusal

import (
	"context"
	"testing"
)

// The refusal read reports the floor admission enforces; when that floor
// cannot be read (the source answers the empty unavailable value) it is
// unavailable, never the composed product floor.
func TestReadServiceDoesNotReportTheProductFloorWhenTheRuntimeFloorIsUnreadable(t *testing.T) {
	s := &ReadService{repository: &Repository{versionBytes: 64}, minimumOS: "27.0"}
	s.WithMinimumSource(func(context.Context) string { return "" })
	if got := s.currentMinimum(context.Background()); got != "" {
		t.Fatalf("unreadable floor reported as %q, want unavailable", got)
	}
	s.WithMinimumSource(func(context.Context) string { return "28.1" })
	if got := s.currentMinimum(context.Background()); got != "28.1" {
		t.Fatalf("readable floor reported as %q, want 28.1", got)
	}
}
