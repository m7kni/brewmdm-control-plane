package maintenancewindow

import (
	"encoding/json"
	"testing"
	"time"
)

func TestWindowJSONKeepsEveryDistinctAPIField(t *testing.T) {
	t.Parallel()
	value := Window{
		FixedStart:  time.Date(2026, 8, 25, 9, 0, 0, 0, time.UTC),
		FixedEnd:    time.Date(2026, 8, 25, 10, 0, 0, 0, time.UTC),
		LocalStart:  time.Date(2026, 8, 26, 11, 0, 0, 0, time.UTC),
		LocalEnd:    time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC),
		StartMinute: 540,
		EndMinute:   1020,
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var record map[string]json.RawMessage
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	for _, key := range []string{"fixedStart", "fixedEnd", "localStart", "localEnd", "startMinute", "endMinute"} {
		if _, ok := record[key]; !ok {
			t.Errorf("JSON omitted %q: %s", key, raw)
		}
	}
}

func TestEvaluateWeeklyDeviceLocalWindowAcrossZones(t *testing.T) {
	t.Parallel()
	window := Window{
		ID: "quiet-hours", Name: "Developer quiet hours", Kind: KindWeekly,
		TimeBasis: TimeBasisDeviceLocal, Weekdays: WeekdayMask(1 << time.Monday),
		StartMinute: 9 * 60, EndMinute: 17 * 60,
	}
	now := time.Date(2026, 8, 24, 8, 30, 0, 0, time.UTC) // Monday.

	london := Evaluate(now, "Europe/London", []Window{window})
	if !london.Blocked || !london.NextOpen.Equal(time.Date(2026, 8, 24, 16, 0, 0, 0, time.UTC)) {
		t.Fatalf("London decision = %#v", london)
	}
	tokyo := Evaluate(now, "Asia/Tokyo", []Window{window})
	if tokyo.Blocked {
		t.Fatalf("Tokyo decision = %#v, want open after local quiet hours", tokyo)
	}
}

func TestEvaluateFixedWeeklyWindowUsesOneInstantAcrossZones(t *testing.T) {
	t.Parallel()
	window := Window{
		ID: "fixed-quiet-hours", Name: "London quiet hours", Kind: KindWeekly,
		TimeBasis: TimeBasisFixed, FixedTimezone: "Europe/London",
		Weekdays: WeekdayMask(1 << time.Monday), StartMinute: 9 * 60, EndMinute: 17 * 60,
	}
	now := time.Date(2026, 8, 24, 8, 30, 0, 0, time.UTC)
	decision := Evaluate(now, "Asia/Tokyo", []Window{window})
	want := time.Date(2026, 8, 24, 16, 0, 0, 0, time.UTC)
	if !decision.Blocked || !decision.NextOpen.Equal(want) {
		t.Fatalf("fixed decision = %#v, want next open %s", decision, want)
	}
}

func TestEvaluateDeviceLocalWindowUsesDSTOffsetAtBoundary(t *testing.T) {
	t.Parallel()
	window := Window{
		ID: "sunday-freeze", Name: "Sunday freeze", Kind: KindWeekly,
		TimeBasis: TimeBasisDeviceLocal, Weekdays: WeekdayMask(1 << time.Sunday),
		StartMinute: 0, EndMinute: 4 * 60,
	}
	now := time.Date(2026, 3, 29, 0, 30, 0, 0, time.UTC)
	decision := Evaluate(now, "Europe/London", []Window{window})
	// The clocks advance at 01:00 UTC, so 04:00 local is 03:00 UTC.
	want := time.Date(2026, 3, 29, 3, 0, 0, 0, time.UTC)
	if !decision.Blocked || !decision.NextOpen.Equal(want) {
		t.Fatalf("DST decision = %#v, want next open %s", decision, want)
	}
}

func TestEvaluateOverlappingWindowsFindsFirstActuallyOpenInstant(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 10, 30, 0, 0, time.UTC)
	windows := []Window{
		{ID: "release", Name: "Release freeze", Kind: KindOneOff, TimeBasis: TimeBasisFixed, FixedStart: now.Add(-time.Hour), FixedEnd: now.Add(time.Hour)},
		{ID: "close", Name: "Quarter close", Kind: KindOneOff, TimeBasis: TimeBasisFixed, FixedStart: now.Add(30 * time.Minute), FixedEnd: now.Add(2 * time.Hour)},
	}
	decision := Evaluate(now, "", windows)
	if !decision.Blocked || decision.WindowID != "close" && decision.WindowID != "release" || !decision.NextOpen.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("overlap decision = %#v", decision)
	}
}

func TestEvaluateDeviceLocalOneOffUsesWallClockDateAndZone(t *testing.T) {
	t.Parallel()
	window := Window{
		ID: "local-one-off", Name: "Local release freeze", Kind: KindOneOff,
		TimeBasis:  TimeBasisDeviceLocal,
		LocalStart: time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC),
		LocalEnd:   time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC),
	}
	now := time.Date(2026, 8, 24, 8, 30, 0, 0, time.UTC)
	decision := Evaluate(now, "Europe/London", []Window{window})
	if !decision.Blocked || !decision.NextOpen.Equal(time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("local one-off decision = %#v", decision)
	}
}

func TestEvaluateRejectsMissingDeviceTimezoneClosed(t *testing.T) {
	t.Parallel()
	window := Window{
		ID: "local", Name: "Local quiet hours", Kind: KindWeekly,
		TimeBasis: TimeBasisDeviceLocal, Weekdays: WeekdayMask(1 << time.Monday),
		StartMinute: 0, EndMinute: 60,
	}
	decision := Evaluate(time.Date(2026, 8, 24, 0, 30, 0, 0, time.UTC), "", []Window{window})
	if !decision.Blocked || decision.Reason != ReasonTimezoneUnavailable || decision.NextOpen.IsZero() {
		t.Fatalf("missing-timezone decision = %#v", decision)
	}
}
