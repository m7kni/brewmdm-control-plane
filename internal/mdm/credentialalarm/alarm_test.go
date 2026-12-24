package credentialalarm

import (
	"testing"
	"time"
)

// The documented BMC-0180 schedule: 60, 30, 14 and 7 days before expiry, then
// expired. Each boundary is inclusive and one nanosecond earlier is still the
// wider window (or no alarm before 60 days).
func TestWindowAtScheduleBoundaries(t *testing.T) {
	expiresAt := time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	epsilon := time.Nanosecond
	for _, tc := range []struct {
		name   string
		now    time.Time
		want   Window
		alarms bool
	}{
		{"60d minus epsilon is silent", expiresAt.Add(-60*day - epsilon), "", false},
		{"60d boundary", expiresAt.Add(-60 * day), Window60, true},
		{"60d plus epsilon", expiresAt.Add(-60*day + epsilon), Window60, true},
		{"just before 30d", expiresAt.Add(-30*day - epsilon), Window60, true},
		{"30d boundary", expiresAt.Add(-30 * day), Window30, true},
		{"just before 14d", expiresAt.Add(-14*day - epsilon), Window30, true},
		{"14d boundary", expiresAt.Add(-14 * day), Window14, true},
		{"just before 7d", expiresAt.Add(-7*day - epsilon), Window14, true},
		{"7d boundary", expiresAt.Add(-7 * day), Window7, true},
		{"just before expiry", expiresAt.Add(-epsilon), Window7, true},
		{"expiry instant", expiresAt, WindowExpired, true},
		{"after expiry", expiresAt.Add(epsilon), WindowExpired, true},
		{"long expired", expiresAt.Add(400 * day), WindowExpired, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, alarms := WindowAt(tc.now, expiresAt)
			if got != tc.want || alarms != tc.alarms {
				t.Fatalf("WindowAt() = (%q, %v), want (%q, %v)", got, alarms, tc.want, tc.alarms)
			}
		})
	}
	if _, alarms := WindowAt(time.Time{}, expiresAt); alarms {
		t.Fatal("zero clock alarmed")
	}
	if _, alarms := WindowAt(expiresAt, time.Time{}); alarms {
		t.Fatal("zero expiry alarmed")
	}
}

// The ADE custody projection reports (WindowDays, Expired); the consumer maps
// exactly the documented thresholds and refuses anything else.
func TestWindowForDaysMapsTheADEProjection(t *testing.T) {
	for _, tc := range []struct {
		days    int
		expired bool
		want    Window
		ok      bool
	}{
		{60, false, Window60, true},
		{30, false, Window30, true},
		{14, false, Window14, true},
		{7, false, Window7, true},
		{7, true, WindowExpired, true},
		{0, false, "", false},
		{45, false, "", false},
		{90, false, "", false},
	} {
		got, ok := WindowForDays(tc.days, tc.expired)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("WindowForDays(%d, %v) = (%q, %v), want (%q, %v)", tc.days, tc.expired, got, ok, tc.want, tc.ok)
		}
	}
}
