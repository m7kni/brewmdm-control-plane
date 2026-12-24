package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// The unused prerequisite must install its complete fence without requiring
// later workload tables or a cohort runtime. Keep this proof at immutable 051.
func TestCohortMigrationInstallsSourceFence(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "051" {
			index = i
			break
		}
	}
	if index < 0 {
		t.Fatal("cohort prerequisite migration 051 is missing")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	baseline := fpSnapshotSource(t, current, index)
	fpApply(ctx, t, h, baseline)
	fixture := fpSeedCustodyAndBindings(ctx, t, h)
	identity := readInstanceIdentity(ctx, t, h)
	var before string
	ledgerSQL := `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m WHERE id<'051'`
	if err = h.MigrationPool().QueryRow(ctx, ledgerSQL).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		fpApply(ctx, t, h, target)
		fpAssertCustodyAndBindings(ctx, t, h, fixture)
		if readInstanceIdentity(ctx, t, h) != identity {
			t.Fatal("cohort prerequisite changed instance identity")
		}
		var after string
		if err = h.MigrationPool().QueryRow(ctx, ledgerSQL).Scan(&after); err != nil || after != before {
			t.Fatalf("prior ledger changed: %v", err)
		}
		if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
			t.Fatal("migrated cohort prerequisite differs from fresh catalogue")
		}
	}
	var ledgerCount int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='051' AND from_digest=$1 AND to_digest=$2`, baseline.HexDigest(), target.HexDigest()).Scan(&ledgerCount); err != nil || ledgerCount != 1 {
		t.Fatalf("cohort prerequisite ledger count=%d err=%v", ledgerCount, err)
	}
	var sources, protected int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE
	 EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('public.'||r.source_name)::regclass AND tgname='mdm_cohort_source_movement' AND tgenabled='O') AND
	 EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('public.'||r.source_name)::regclass AND tgname='mdm_cohort_source_no_truncate' AND tgenabled='O'))
	 FROM mdm_cohort_source_registry r`).Scan(&sources, &protected); err != nil || sources != 119 || protected != sources {
		t.Fatalf("051 source protection: sources=%d protected=%d err=%v", sources, protected, err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT lock_mdm_cohort_sources()`); err != nil {
		t.Fatalf("application-role fixed fence: %v", err)
	}
	var locked int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN mdm_cohort_source_registry r ON l.relation=('public.'||r.source_name)::regclass WHERE l.pid=pg_backend_pid() AND l.mode='ShareLock' AND l.granted`).Scan(&locked); err != nil || locked != sources {
		t.Fatalf("application fence locks=%d want=%d err=%v", locked, sources, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Test an independent statement so a permission error cannot be hidden by
	// an already-aborted transaction. The app must not forge movement evidence.
	_, err = h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_cohort_source_movements`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("application movement deletion error=%v", err)
	}
	_, err = h.MigrationPool().Exec(ctx, `TRUNCATE endpoint_liveness_runtime_policy`)
	if !errors.As(err, &pgErr) || pgErr.Code != "P0001" {
		t.Fatalf("source truncate did not reach refusal trigger: %v", err)
	}
	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	var xid string
	if err = writer.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&xid); err != nil {
		t.Fatal(err)
	}
	if _, err = writer.Exec(ctx, `UPDATE mdm_devices SET os_version='26.1' WHERE device_channel_id=$1`, fixture.DeviceChannel); err != nil {
		t.Fatal(err)
	}
	if err = writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var visible int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_movements WHERE source_name='mdm_devices' AND operation='UPDATE' AND writer_xid=$1::xid8 AND old_key=new_key AND old_row<>new_row AND pg_visible_in_snapshot(writer_xid,pg_current_snapshot())`, xid).Scan(&visible); err != nil || visible != 1 {
		t.Fatalf("committed xid8 movement visibility count=%d err=%v", visible, err)
	}
}
