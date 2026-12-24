package advisory

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

// The publication fence compares multisets, including the writer's xid and
// both hashes. Use the original generic row functions as the independent
// oracle, including for generated columns and a foreign-key cascade.
func TestAdvisoryCohortMovementBatches(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	seedAdvisoryFleet(ctx, t, h, owner.UserID, 3, 2)
	svc := &Service{pool: h.ApplicationPool(), mapper: NewCuratedMapper(), provider: &fleetProvider{state: ProviderAvailable}}
	receipt, err := svc.Refresh(ctx)
	if err != nil || receipt.AssessedCount != 15 || receipt.FindingCount != 6 {
		t.Fatalf("refresh = %+v, %v", receipt, err)
	}
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	exec := func(q string) {
		t.Helper()
		if _, err := tx.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TEMP TABLE expected_movements ON COMMIT DROP AS
		WITH inputs AS (
			SELECT 'advisory_package_assessments' AS source_name, a.refresh_id, to_jsonb(a) AS value FROM advisory_package_assessments a
			UNION ALL
			SELECT 'advisory_findings', f.refresh_id, to_jsonb(f) FROM advisory_findings f
		)
		SELECT source_name, mdm_cohort_key_hash(value, key_columns) AS key_hash,
			mdm_cohort_row_hash(value) AS row_hash, episode_insert_xid AS writer
		FROM inputs JOIN mdm_cohort_source_registry USING (source_name)
		JOIN advisory_refreshes r ON r.id=inputs.refresh_id`)
	checkAdvisoryMovements(t, tx, "INSERT", 21)
	exec(`UPDATE advisory_findings SET severity=severity`)
	exec(`UPDATE advisory_package_assessments SET assessment_state=assessment_state`)
	checkAdvisoryMovements(t, tx, "UPDATE", 21)
	exec(`DELETE FROM advisory_package_assessments`)
	exec(`DELETE FROM advisory_package_assessments`)
	checkAdvisoryMovements(t, tx, "DELETE", 21)
	var batches int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_trigger
		WHERE tgrelid IN ('advisory_package_assessments'::regclass, 'advisory_findings'::regclass)
		AND tgname LIKE 'mdm_cohort_source_movement%' AND tgenabled='O'
		AND ((tgtype=4 AND tgnewtable IS NOT NULL) OR (tgtype=8 AND tgoldtable IS NOT NULL))`).Scan(&batches); err != nil || batches != 4 {
		t.Fatalf("statement triggers with transition tables = %d, want 4: %v", batches, err)
	}
}

func checkAdvisoryMovements(t *testing.T, tx pgx.Tx, op string, want int) {
	t.Helper()
	var count, differences int
	err := tx.QueryRow(t.Context(), `WITH expected AS (
		SELECT source_name, CASE WHEN $1='INSERT' THEN writer ELSE pg_current_xact_id() END AS writer,
			CASE WHEN $1<>'INSERT' THEN key_hash END, CASE WHEN $1<>'DELETE' THEN key_hash END,
			CASE WHEN $1<>'INSERT' THEN row_hash END, CASE WHEN $1<>'DELETE' THEN row_hash END
		FROM expected_movements
	), actual AS (
		SELECT source_name, writer_xid, old_key, new_key, old_row, new_row
		FROM mdm_cohort_source_movements
		WHERE source_name IN ('advisory_package_assessments','advisory_findings') AND operation=$1
	), difference AS (
		(SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)
		UNION ALL (SELECT * FROM actual EXCEPT ALL SELECT * FROM expected)
	)
	SELECT (SELECT count(*) FROM actual), (SELECT count(*) FROM difference)`, op).Scan(&count, &differences)
	if err != nil || count != want || differences != 0 {
		t.Fatalf("%s movements = %d, mismatched = %d, want %d and 0: %v", op, count, differences, want, err)
	}
}

// Interrupt after assessments have been written. A later concurrent pair
// must leave only the two committed transactions' movements in the ledger.
func TestAdvisoryMovementRollbackAndConcurrentRefresh(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	seedAdvisoryFleet(ctx, t, h, owner.UserID, 3, 2)
	interrupted, cancel := context.WithCancel(ctx)
	defer cancel()
	trace := &advisoryStatementTrace{cancelOn: "INSERT INTO advisory_findings", cancel: cancel}
	svc := &Service{pool: tracedAdvisoryPool(ctx, t, h, trace), mapper: NewCuratedMapper(), provider: &fleetProvider{state: ProviderAvailable}}
	if _, err := svc.Refresh(interrupted); err == nil || interrupted.Err() == nil {
		t.Fatalf("expected interruption before findings, got %v", err)
	}
	if n, _, _ := trace.counts(); n != 1 {
		t.Fatalf("cancelled before finishing a batch: %d", n)
	}
	check := func(want int) {
		t.Helper()
		var refreshes, assessments, findings, writers int
		err := h.ApplicationPool().QueryRow(ctx, `SELECT
		 (SELECT count(*) FROM advisory_refreshes),
		 count(*) FILTER (WHERE source_name='advisory_package_assessments'),
		 count(*) FILTER (WHERE source_name='advisory_findings'),
		 count(DISTINCT writer_xid)
		 FROM mdm_cohort_source_movements WHERE operation='INSERT'
		 AND source_name IN ('advisory_package_assessments','advisory_findings')`).Scan(&refreshes, &assessments, &findings, &writers)
		if err != nil || refreshes != want || assessments != 15*want || findings != 6*want || writers != want {
			t.Fatalf("want %d commits, got refreshes=%d assessments=%d findings=%d writers=%d: %v", want, refreshes, assessments, findings, writers, err)
		}
	}
	check(0)
	svc.pool = h.ApplicationPool()
	done := make(chan error, 2)
	for range 2 {
		go func() { _, err := svc.Refresh(ctx); done <- err }()
	}
	first, second := <-done, <-done
	if first != nil || second != nil {
		t.Fatalf("concurrent refreshes: %v, %v", first, second)
	}
	check(2)
}
