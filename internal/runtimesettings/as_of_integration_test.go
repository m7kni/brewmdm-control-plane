package runtimesettings_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// A past value comes from the audit fact of the first change after that time.
func TestRuntimeSettingsReadAsOfAPastTime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	const key = "vulnerabilities.remediationDays.critical"
	now := func() time.Time {
		t.Helper()
		var at time.Time
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	times := []time.Time{now()}
	for revision, value := range []string{"20", "40"} {
		if _, err := store.Update(ctx, owner, key, json.RawMessage(value), int64(revision)); err != nil {
			t.Fatal(err)
		}
		times = append(times, now())
	}
	read := func(at time.Time) (int64, error) {
		t.Helper()
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		value, readErr := runtimesettings.RemediationDaysCritical.Get(ctx, store.InTxAt(tx, at))
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil {
			t.Fatalf("transaction unusable after the read: %v", err)
		}
		return value, readErr
	}
	for index, want := range []int64{15, 20, 40} {
		if got, err := read(times[index]); err != nil || got != want {
			t.Errorf("value at time %d = %d, %v; want %d", index, got, err, want)
		}
	}
	// Without the audit fact the past value is unknown: the default, with an error.
	if _, err := harness.AdminPool().Exec(ctx, `DELETE FROM audit_events WHERE event_type = 'settings.runtime.changed'`); err != nil {
		t.Fatal(err)
	}
	if got, err := read(times[1]); !errors.Is(err, runtimesettings.ErrUnavailable) || got != 15 {
		t.Fatalf("value without its audit fact = %d, %v", got, err)
	}
	if got, err := read(times[2]); err != nil || got != 40 {
		t.Fatalf("current value without audit facts = %d, %v", got, err)
	}
}
