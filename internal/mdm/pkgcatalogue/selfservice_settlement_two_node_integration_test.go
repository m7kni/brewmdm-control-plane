package pkgcatalogue_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// Two nodes run the maintenance pass on the same minute. The second reaches
// the failure scan while the first still holds it, waits, and finds the scan
// moved. It yields that pass to the first node; it does not report a fault.
func TestSelfServiceFailureSweepYieldsToAnotherNodesPass(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	second, err := pgxpool.NewWithConfig(f.ctx, f.h.ApplicationPool().Config())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	first, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(f.ctx) }()
	if _, err := first.Exec(f.ctx, `UPDATE mdm_self_service_failure_scan SET after_position = 0, through_position = 0 WHERE singleton`); err != nil {
		t.Fatal(err)
	}

	type outcome struct {
		recorded int
		err      error
	}
	done := make(chan outcome, 1)
	go func() {
		recorded, err := pkgcatalogue.SweepSelfServiceFailures(f.ctx, second)
		done <- outcome{recorded, err}
	}()
	deadline := time.Now().Add(30 * time.Second)
	for waiting := false; !waiting; {
		if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
 WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock'
 AND query LIKE '%FROM mdm_self_service_failure_scan%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if !waiting {
			if time.Now().After(deadline) {
				t.Fatal("the second node's sweep never waited for the scan row")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if err := first.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.err != nil || got.recorded != 0 {
		t.Fatalf("sweep beside another node's pass recorded %d failures: %v", got.recorded, got.err)
	}
	// The yielding node's next pass takes the scan as usual.
	if recorded, err := pkgcatalogue.SweepSelfServiceFailures(f.ctx, second); err != nil || recorded != 0 {
		t.Fatalf("next sweep on the yielding node recorded %d failures: %v", recorded, err)
	}
}
