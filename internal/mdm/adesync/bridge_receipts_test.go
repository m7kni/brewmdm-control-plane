package adesync

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// A completed provider exchange must leave DB-time receipts; application cursor
// time cannot become the freshness witness for an enrolment authority decision.
func TestBridgeSyncDatabaseReceipts(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := New(wireClient(t, func(*http.Request) (*http.Response, error) {
		return reply(200, page("COMPLETE", false, `{"serial_number":"A","profile_uuid":"profile","profile_status":"assigned"}`)), nil
	}), store, Binding{"server", "v1"}, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately unrelated to DB time: this is only the legacy cursor clock.
	s.now = func() time.Time { return fixtureNow }
	var before, after time.Time
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err = s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	var started, completed time.Time
	var full bool
	var version string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT r.sync_started_at,r.sync_completed_at,r.full_fetch,r.credential_version FROM mdm_ade_sync_receipts r JOIN mdm_ade_sync_state s ON s.bridge_receipt_id=r.receipt_id WHERE s.server_id='server'`).Scan(&started, &completed, &full, &version); err != nil {
		t.Fatalf("completed HTTP sync has no database freshness receipt: %v", err)
	}
	if !full || version != "v1" || started.Before(before) || completed.Before(started) || completed.After(after) || started.Equal(fixtureNow) {
		t.Fatal("receipt does not bound the actual complete database run")
	}
}
