package schema_test

import (
	"bytes"
	"testing"
	"time"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestProfileCohortMovementsUpgrade(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	prior, index := auditSchemaAt(t, current, "320")
	next := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, next)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	// Keep an old writer and its prepared statement across the trigger change.
	app := h.ApplicationPool()
	const write = `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 SELECT gen_random_uuid(),gen_random_uuid()::text,'DeviceInformation','example',now()+interval '1 hour' FROM generate_series(1,$1::integer)`
	conn, err := app.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Conn().Prepare(ctx, "insert_commands", write); err != nil {
		t.Fatal(err)
	}
	const movements = `SELECT jsonb_agg(to_jsonb(m) ORDER BY id)::text FROM (SELECT * FROM mdm_cohort_source_movements WHERE source_name='mdm_commands' ORDER BY id LIMIT 3) m`
	if _, err := conn.Exec(ctx, "insert_commands", 3); err != nil {
		t.Fatal(err)
	}
	before := chainText(ctx, t, app, movements)
	concurrent := upgradeWithCommandWriters(t, h, next, write)
	assertMigrationState(ctx, t, h, next, index+1)
	if chainText(ctx, t, app, `SELECT (prosecdef AND proconfig=ARRAY['search_path=pg_catalog'])::text FROM pg_proc WHERE oid='public.record_cohort_movement_batch()'::regprocedure`) != "true" {
		t.Fatal("batch trigger must run as definer with only pg_catalog on the search path")
	}
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("upgraded catalogue differs from fresh install")
	}
	if chainText(ctx, t, app, movements) != before {
		t.Fatal("migration changed existing movements")
	}
	if _, err := conn.Exec(ctx, "insert_commands", 3); err != nil {
		t.Fatal(err)
	}
	var matched int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM mdm_commands c JOIN mdm_cohort_source_movements m
 ON m.source_name='mdm_commands' AND m.operation='INSERT'
 AND m.new_key=mdm_cohort_key_hash(to_jsonb(c),ARRAY['id']) AND m.new_row=mdm_cohort_row_hash(to_jsonb(c))`).Scan(&matched); err != nil || matched != 6+concurrent {
		t.Fatalf("matched %d command movements, want %d: %v", matched, 6+concurrent, err)
	}
}

func upgradeWithCommandWriters(t *testing.T, h *testdb.Harness, next appschema.Source, write string) int {
	t.Helper()
	ctx := t.Context()
	app := h.ApplicationPool()
	// An old server can keep reading while writers queue on either side of the DDL.
	reader, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Rollback(ctx) }()
	if _, err := reader.Exec(ctx, `SELECT 1 FROM mdm_devices,mdm_commands,mdm_enrolment_queue,mdm_profile_command_ownership,
 mdm_profile_intent_receipts,mdm_profile_route_actions,mdm_profile_route_audit LIMIT 0`); err != nil {
		t.Fatal(err)
	}
	writer, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	if _, err := writer.Exec(ctx, write, 1); err != nil {
		t.Fatal(err)
	}
	// A command result locks its device, updates the queue and then updates
	// the route action. Authenticate takes the last two locks in reverse.
	result, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = result.Rollback(ctx) }()
	if _, err := result.Exec(ctx, `SELECT device_channel_id FROM mdm_devices FOR UPDATE;
UPDATE mdm_enrolment_queue SET updated_at=clock_timestamp() WHERE false`); err != nil {
		t.Fatal(err)
	}
	applied := make(chan error, 1)
	go func() { applied <- appschema.Apply(ctx, h.MigrationPool(), next) }()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	waitForLock := func(table, mode string) {
		t.Helper()
		for chainText(ctx, t, h.AdminPool(), `SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND relation=$2::regclass
AND mode=$1 AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))::text`, mode, table) != "true" {
			select {
			case err := <-applied:
				t.Fatalf("migration finished beside open writer: %v", err)
			case <-poll.C:
			}
		}
	}
	waitForLock("mdm_devices", "ExclusiveLock")
	if _, err := result.Exec(ctx, `UPDATE mdm_profile_route_actions SET updated_at=clock_timestamp() WHERE false`); err != nil {
		t.Fatal(err)
	}
	if err := result.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	waitForLock("mdm_commands", "ShareRowExclusiveLock")
	const writers, inserts = 4, 10
	done := make(chan error, writers)
	for range writers {
		go func() {
			for range inserts {
				if _, err := app.Exec(ctx, write, 1); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	waitForLock("mdm_commands", "RowExclusiveLock")
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-applied; err != nil {
		t.Error(err)
	}
	for range writers {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	return 1 + writers*inserts
}
