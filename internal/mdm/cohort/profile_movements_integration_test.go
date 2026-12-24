package cohort

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestProfileMovementTriggerCalls(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	ctx := t.Context()
	tx, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `SET LOCAL track_functions='pl';
 INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 SELECT gen_random_uuid(),gen_random_uuid()::text,'DeviceInformation','example',now()+interval '1 hour' FROM generate_series(1,2000)`); err != nil {
		t.Fatal(err)
	}
	var calls, movements int
	if err := tx.QueryRow(ctx, `SELECT (SELECT coalesce(sum(calls),0) FROM pg_stat_xact_user_functions WHERE funcname IN ('record_mdm_cohort_source_movement','record_cohort_movement_batch')),
 (SELECT count(*) FROM mdm_cohort_source_movements WHERE source_name='mdm_commands' AND writer_xid=pg_current_xact_id())`).Scan(&calls, &movements); err != nil || calls != 1 || movements != 2000 {
		t.Fatalf("movement triggers called %d times for %d rows, want one call for 2000 rows: %v", calls, movements, err)
	}
}

// Replay the same stored rows with the pre-upgrade triggers and the new ones
// under one writer xid. As in finalFence, preserve duplicates and compare
// complete evidence without the sequence allocated to each ledger entry.
func TestProfileMovementEvidence(t *testing.T) {
	t.Parallel()
	f := newDirectWithdrawal(t)
	for range 3 {
		f.install(t, f.mac(t, false))
	}
	ctx := t.Context()
	tx, err := f.h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	exec := func(sql string) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	tables := []string{"mdm_commands", "mdm_enrolment_queue", "mdm_profile_route_actions", "mdm_profile_command_ownership", "mdm_profile_intent_receipts", "mdm_profile_route_audit"}
	for _, table := range tables {
		exec("CREATE TEMP TABLE saved_" + table + " ON COMMIT DROP AS SELECT * FROM " + table)
	}
	replay := func() string {
		t.Helper()
		// Removing queue positions cascades to ownership. Route actions and
		// receipts keep the original ids, generations and actors on reinsertion.
		exec(`DELETE FROM mdm_enrolment_queue; DELETE FROM mdm_commands;
   DELETE FROM mdm_profile_route_actions; DELETE FROM mdm_profile_intent_receipts;
   DELETE FROM mdm_profile_route_audit`)
		for _, table := range tables {
			exec("INSERT INTO " + table + " SELECT * FROM saved_" + table + " ORDER BY 1 LIMIT 1")
			exec("INSERT INTO " + table + " SELECT * FROM saved_" + table + " ON CONFLICT DO NOTHING")
			exec("DELETE FROM " + table + " WHERE false")
		}
		exec(`UPDATE mdm_profile_route_actions SET state='parked';
   INSERT INTO mdm_commands SELECT * FROM saved_mdm_commands ON CONFLICT (id) DO UPDATE SET expires_at=EXCLUDED.expires_at + interval '1 hour'`)
		var evidence string
		var sources int
		if err := tx.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(m)-'id' ORDER BY (to_jsonb(m)-'id'))::text,count(DISTINCT source_name)
  FROM mdm_cohort_source_movements m WHERE writer_xid=pg_current_xact_id() AND source_name=ANY($1)`, tables).Scan(&evidence, &sources); err != nil || sources != len(tables) {
			t.Fatalf("movement sources %d: %v", sources, err)
		}
		return evidence
	}
	exec("SAVEPOINT legacy")
	for _, table := range tables {
		exec("DROP TRIGGER mdm_cohort_source_movement_insert ON " + table)
		exec("DROP TRIGGER mdm_cohort_source_movement_delete ON " + table)
		exec("CREATE OR REPLACE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON " + table + " FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement()")
	}
	before := replay()
	exec("ROLLBACK TO legacy")
	if after := replay(); before != after {
		t.Fatal("profile movement evidence differs from the row triggers")
	}
}

// Both writers hold their first registry reference when the other source
// is written. A stronger, incompatible registry lock would block here.
func TestProfileMovementOppositeWriters(t *testing.T) {
	t.Parallel()
	f := newDirectWithdrawal(t)
	f.install(t, f.mac(t, false))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pool := f.h.ApplicationPool()
	a, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Rollback(context.WithoutCancel(ctx)) }()
	b, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Rollback(context.WithoutCancel(ctx)) }()
	const commands = `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 SELECT gen_random_uuid(),gen_random_uuid()::text,'DeviceInformation','example',now()+interval '1 hour' FROM generate_series(1,3)`
	const audits = `INSERT INTO mdm_profile_route_audit(id,event_type,assignment_id,generation,route)
 SELECT gen_random_uuid(),'mdm.profile.generation-retired',id,generation,desired_route FROM mdm_profile_assignments CROSS JOIN generate_series(1,3)`
	for _, step := range []struct {
		tx  pgx.Tx
		sql string
	}{{a, commands}, {b, audits}, {a, audits}, {b, commands}} {
		tag, err := step.tx.Exec(ctx, step.sql)
		if err != nil || tag.RowsAffected() != 3 {
			t.Fatalf("opposite writer affected %d rows: %v", tag.RowsAffected(), err)
		}
	}
	for _, tx := range []pgx.Tx{a, b} {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_movements WHERE writer_xid=pg_current_xact_id()`).Scan(&n); err != nil || n != 6 {
			t.Fatalf("movements %d: %v", n, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
