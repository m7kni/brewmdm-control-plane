package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestADEReleaseWakeMigrationPreservesCustody(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	const migrationID = "134"
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return step.ID == migrationID
	})
	if index < 0 {
		t.Fatalf("the ADE wake repair migration %s is missing", migrationID)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := migration.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	capture := func(sql string) string {
		t.Helper()
		var data string
		if err := migration.QueryRow(ctx, sql).Scan(&data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	id, generation, queue := uuid.New(), uuid.New(), uuid.New()
	const channel = "synthetic-ade-wake-migration"
	exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,$2)`, channel, generation)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,ade,topic,push_magic,token_hex,token_update_tally)
VALUES($1,$2,$2,'device',true,true,'fixture-topic','fixture-magic','aa',1)`, id, channel)
	exec(`INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at,hold_started_at,hold_authentication_generation)
VALUES($1,true,statement_timestamp(),statement_timestamp()-interval '1 hour',$2)`, id, generation)
	deferred := uuid.New()
	exec(`WITH commands AS (
 INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES(gen_random_uuid(),'fixture-install','InstallProfile','profile',statement_timestamp()+interval '1 day'),
       (gen_random_uuid(),'fixture-release','DeviceConfigured','release',statement_timestamp()+interval '1 day') RETURNING id,request_type
)
INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts)
SELECT CASE WHEN request_type='InstallProfile' THEN $2::uuid ELSE $3::uuid END, $1, id,
 CASE WHEN request_type='InstallProfile' THEN 1 ELSE 2 END,'queued',
 CASE WHEN request_type='InstallProfile' THEN statement_timestamp() END, (request_type='InstallProfile')::int FROM commands`, id, deferred, queue)
	exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload)
SELECT id,enrolment_id,command_id,'NotNow','deferred' FROM mdm_enrolment_queue WHERE id=$1`, deferred)
	exec(`INSERT INTO mdm_command_result_history(id,queue_id,status,raw_payload) VALUES(gen_random_uuid(),$1,'NotNow','deferred')`, deferred)
	exec(`UPDATE mdm_push_dispatch SET rewake=true,attempts=3,lease_id=gen_random_uuid(),lease_until=clock_timestamp()+interval '1 minute' WHERE enrolment_id=$1`, id)
	exec(`INSERT INTO mdm_push_rewakes(enrolment_id,accepted_at,due_at,delay_hours)
VALUES($1,statement_timestamp()-interval '30 minutes',statement_timestamp()+interval '30 minutes',1)`, id)
	const custody = `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY enrolment_id) FROM mdm_setup_assistant_states s),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY id) FROM mdm_commands c),
 (SELECT jsonb_agg(to_jsonb(q) ORDER BY id) FROM mdm_enrolment_queue q),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY queue_id) FROM mdm_command_results r),
 (SELECT jsonb_agg(to_jsonb(h) ORDER BY queue_id) FROM mdm_command_result_history h),
 (SELECT jsonb_agg(to_jsonb(w) ORDER BY enrolment_id) FROM mdm_push_dispatch w),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY enrolment_id) FROM mdm_push_rewakes r))::text`
	const ledgerQuery = `SELECT jsonb_agg(to_jsonb(m) ORDER BY id)::text FROM brewmdm_schema_migrations m`
	before, previousLedger := capture(custody), capture(ledgerQuery)

	// Interrupt after DDL but before bookkeeping can commit. Both must roll
	// back, then the same unmodified migration must apply normally.
	exec(`CREATE FUNCTION fixture_fail_wake_ledger() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF to_regclass('public.mdm_ade_release_wake_repairs') IS NOT NULL THEN
  RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='synthetic wake ledger refusal after DDL';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER fixture_fail_wake_ledger BEFORE INSERT ON brewmdm_schema_migrations
FOR EACH ROW EXECUTE FUNCTION fixture_fail_wake_ledger()`)
	var pgErr *pgconn.PgError
	if err := appschema.Apply(ctx, migration, target); !errors.As(err, &pgErr) || pgErr.Message != "synthetic wake ledger refusal after DDL" {
		t.Fatalf("apply did not reach the synthetic ledger refusal: %v", err)
	}
	assertNoRelation(ctx, t, h, "mdm_ade_release_wake_repairs")
	assertStateDigest(ctx, t, h, predecessor.HexDigest())
	if capture(ledgerQuery) != previousLedger || capture(custody) != before {
		t.Fatal("failed migration changed the prior ledger or command/push custody")
	}
	exec(`DROP TRIGGER fixture_fail_wake_ledger ON brewmdm_schema_migrations; DROP FUNCTION fixture_fail_wake_ledger()`)

	fingerprinttest.Apply(ctx, t, h, target)
	appliedLedger := capture(ledgerQuery)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if capture(ledgerQuery) != appliedLedger || capture(custody) != before {
		t.Fatal("apply or repeat apply changed command/push custody or restamped the ledger")
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	var noBackfill bool
	if err := app.QueryRow(ctx, `SELECT count(*)=0 FROM mdm_ade_release_wake_repairs`).Scan(&noBackfill); err != nil || !noBackfill {
		t.Fatalf("expected application read access and no backfill: %v", err)
	}
	wantCode := func(err error, code string) {
		t.Helper()
		var dbErr *pgconn.PgError
		if !errors.As(err, &dbErr) || dbErr.Code != code {
			t.Fatalf("expected SQLSTATE %s, got %v", code, err)
		}
	}
	const insert = `INSERT INTO mdm_ade_release_wake_repairs(queue_id,authentication_generation) VALUES($1,$2)`
	if _, err := app.Exec(ctx, insert, queue, generation); err != nil {
		t.Fatal(err)
	}
	if tag, err := app.Exec(ctx, `UPDATE mdm_ade_release_wake_repairs SET spent=true WHERE queue_id=$1`, queue); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("application cannot spend the record: %v", err)
	}
	_, err = app.Exec(ctx, insert, queue, generation)
	wantCode(err, "23505")
	_, err = app.Exec(ctx, insert, uuid.New(), generation)
	wantCode(err, "23503")
	_, err = app.Exec(ctx, `UPDATE mdm_ade_release_wake_repairs SET authentication_generation=$2 WHERE queue_id=$1`, queue, uuid.New())
	wantCode(err, "42501")
	_, err = app.Exec(ctx, `DELETE FROM mdm_ade_release_wake_repairs WHERE queue_id=$1`, queue)
	wantCode(err, "42501")
	_, err = h.DeliveryPool().Exec(ctx, `SELECT queue_id FROM mdm_ade_release_wake_repairs`)
	wantCode(err, "42501")
	if _, err := app.Exec(ctx, `DELETE FROM mdm_enrolment_queue WHERE id=$1`, queue); err != nil {
		t.Fatal(err)
	}
	var cascaded bool
	if err := app.QueryRow(ctx, `SELECT count(*)=0 FROM mdm_ade_release_wake_repairs`).Scan(&cascaded); err != nil || !cascaded {
		t.Fatalf("deleting the release must cascade the repair: %v", err)
	}
}
