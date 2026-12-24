package softwareupdate

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The catalogue an iOS OS currency verdict is judged against must be a recent
// accepted snapshot. A poller that stalled never records a failure, so only
// the snapshot's age shows it: an older snapshot is no reference.
func TestReadCurrentIOSCatalogueRefusesASnapshotOlderThanTheBound(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	read := func(now time.Time, maxAge time.Duration) *Catalogue {
		t.Helper()
		tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		catalogue, err := ReadCurrentIOSCatalogue(ctx, tx, now, maxAge)
		if err != nil {
			t.Fatal(err)
		}
		return catalogue
	}
	fetched := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	// No snapshot at all is no reference.
	if read(fetched, 3*day) != nil {
		t.Fatal("a catalogue without any snapshot was returned")
	}
	snapshot := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,fetched_at,response_status,content_type,body,body_sha256,parser_version) VALUES ($1,'https://gdmf.apple.com/v2/pmv',$2,200,'application/json',$3,sha256($3),1)`, snapshot, fetched, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET current_snapshot_id=$1,last_success_at=$2::timestamptz,last_attempt_at=$2::timestamptz,next_attempt_at=$2::timestamptz+interval '24 hours',last_error_code=NULL WHERE singleton`, snapshot, fetched); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		now    time.Time
		maxAge time.Duration
		want   bool
	}{
		{"fresh", fetched.Add(time.Hour), 3 * day, true},
		{"exactly at the bound", fetched.Add(3 * day), 3 * day, true},
		{"a second past the bound", fetched.Add(3*day + time.Second), 3 * day, false},
		{"weeks stale", fetched.Add(30 * day), 3 * day, false},
		{"no bound is no reference", fetched, 0, false},
		{"no clock is no reference", time.Time{}, 3 * day, false},
	} {
		if got := read(test.now, test.maxAge) != nil; got != test.want {
			t.Errorf("%s: catalogue returned = %v, want %v", test.name, got, test.want)
		}
	}
}
