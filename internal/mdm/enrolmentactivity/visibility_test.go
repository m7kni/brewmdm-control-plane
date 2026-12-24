package enrolmentactivity

import (
	"testing"
	"time"
)

func TestMDMInactivityCutoffIncludesTheExactBoundary(t *testing.T) {
	now := time.Date(2026, time.March, 29, 12, 0, 0, 0, time.UTC)
	cutoff := now.Add(-12 * 24 * time.Hour)
	for _, tc := range []struct {
		name   string
		active bool
		seen   time.Time
		want   bool
	}{
		{"before", true, cutoff.Add(-time.Microsecond), true},
		{"equal", true, cutoff, true},
		{"after", true, cutoff.Add(time.Microsecond), false},
		{"unknown", true, time.Time{}, false},
		{"historical", false, cutoff, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, hide := range []bool{false, true} {
				var hideDays int64
				if hide {
					hideDays = 12
				}
				got := policyAt(now, hideDays, 12).Classify(tc.active, tc.seen)
				if !tc.want {
					if got != nil {
						t.Fatalf("want no inactivity label, got %+v", got)
					}
				} else if got == nil || got.HiddenByDefault != hide || !got.LastSeenAt.Equal(tc.seen) {
					t.Fatalf("want inactivity with hide=%v and contact %v, got %+v", hide, tc.seen, got)
				}
			}
		})
	}
}
