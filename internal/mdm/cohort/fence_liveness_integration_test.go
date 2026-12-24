package cohort

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func enrolmentEndpoint(t *testing.T, h *testdb.Harness, enrolment uuid.UUID) uuid.UUID {
	t.Helper()
	var endpoint uuid.UUID
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT c.agent_device_id FROM mdm_agent_device_correlations c JOIN mdm_enrolments e USING (device_channel_id) WHERE e.id=$1`, enrolment).Scan(&endpoint); err != nil {
		t.Fatal(err)
	}
	return endpoint
}

// ageEndpointActivity makes the next authoritative activity a real write that
// changes last_seen_at alone: first activity is already recorded and the write
// interval has passed.
func ageEndpointActivity(t *testing.T, h *testdb.Harness, endpoint uuid.UUID) {
	t.Helper()
	if _, err := h.AdminPool().Exec(t.Context(), `UPDATE managed_endpoints SET created_at=created_at-interval '2 minutes',last_seen_at=created_at-interval '2 minutes',first_authoritative_activity_at=created_at-interval '2 minutes' WHERE id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
}

func movementCount(t *testing.T, h *testdb.Harness, source string) int {
	t.Helper()
	var count int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_cohort_source_movements WHERE source_name=$1`, source).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestPublishAfterTargetedEndpointLiveness(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	endpoint := enrolmentEndpoint(t, h, enrolment)
	ageEndpointActivity(t, h, endpoint)
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	before := movementCount(t, h, "managed_endpoints")
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = deviceliveness.RecordAuthoritativeActivity(ctx, tx, endpoint.String()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if after := movementCount(t, h, "managed_endpoints"); after != before {
		t.Fatalf("liveness wrote %d ledger rows", after-before)
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatalf("publish after targeted liveness: %v", err)
	}
}

func TestFenceStillRefusesNonLivenessEndpointChange(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	endpoint := enrolmentEndpoint(t, h, enrolment)
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring='canary' WHERE id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish after update_ring change=%v, want conflict", err)
	}
	assertNoPublication(ctx, t, h.ApplicationPool())
}

// The filter is exact: last_seen_at alone is ignored, the same write with any
// other column is recorded, on both liveness tables, and no other source moved
// off the single all-events trigger.
func TestMovementLedgerIgnoresOnlyLastSeenAt(t *testing.T) {
	t.Parallel()
	_, h, _, _, enrolment := publicationFixture(t)
	ctx := t.Context()
	admin := h.AdminPool()
	endpoint := enrolmentEndpoint(t, h, enrolment)
	cases := []struct {
		source, table, other string
		id                   uuid.UUID
	}{
		{"managed_endpoints", "managed_endpoints", "update_ring=CASE update_ring WHEN 'canary' THEN 'early' ELSE 'canary' END", endpoint},
		{"mdm_enrolments", "mdm_enrolments", "supervised=NOT COALESCE(supervised,false)", enrolment},
	}
	for _, c := range cases {
		before := movementCount(t, h, c.source)
		if _, err := admin.Exec(ctx, `UPDATE `+c.table+` SET last_seen_at=clock_timestamp() WHERE id=$1`, c.id); err != nil {
			t.Fatal(err)
		}
		if got := movementCount(t, h, c.source); got != before {
			t.Fatalf("%s: last_seen_at alone recorded %d rows", c.source, got-before)
		}
		if _, err := admin.Exec(ctx, `UPDATE `+c.table+` SET last_seen_at=clock_timestamp(),`+c.other+` WHERE id=$1`, c.id); err != nil {
			t.Fatal(err)
		}
		if got := movementCount(t, h, c.source); got != before+1 {
			t.Fatalf("%s: last_seen_at with another column recorded %d rows, want 1", c.source, got-before)
		}
		if _, err := admin.Exec(ctx, `UPDATE `+c.table+` SET `+c.other+` WHERE id=$1`, c.id); err != nil {
			t.Fatal(err)
		}
		if got := movementCount(t, h, c.source); got != before+2 {
			t.Fatalf("%s: other column recorded %d rows, want 2", c.source, got-before)
		}
	}
	var split, unsplit, batched, sources int
	if err := admin.QueryRow(ctx, `SELECT
 count(*) FILTER (WHERE EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('public.'||r.source_name)::regclass AND tgname='mdm_cohort_source_movement' AND tgtype=13 AND tgenabled='O' AND tgfoid='record_mdm_cohort_source_movement()'::regprocedure)
  AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('public.'||r.source_name)::regclass AND tgname='mdm_cohort_source_movement_update' AND tgtype=17 AND tgenabled='O' AND tgqual IS NOT NULL AND tgfoid='record_mdm_cohort_source_movement()'::regprocedure)),
 count(*) FILTER (WHERE EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('public.'||r.source_name)::regclass AND tgname='mdm_cohort_source_movement' AND tgtype=29 AND tgqual IS NULL AND tgenabled='O')),
 count(*) FILTER (WHERE r.source_name IN ('advisory_package_assessments','advisory_findings','posture_rule_result_states',
  'mdm_commands','mdm_enrolment_queue','mdm_profile_command_ownership','mdm_profile_intent_receipts','mdm_profile_route_actions','mdm_profile_route_audit')
  AND 3=(SELECT count(*) FROM pg_trigger WHERE tgrelid=('public.'||r.source_name)::regclass AND tgenabled='O' AND tgqual IS NULL
   AND ((tgtype=17 AND tgname='mdm_cohort_source_movement' AND tgfoid='record_mdm_cohort_source_movement()'::regprocedure)
     OR (tgfoid=to_regprocedure('record_cohort_movement_batch()') AND
      ((tgtype=4 AND tgname='mdm_cohort_source_movement_insert' AND tgnewtable='changed_rows')
       OR (tgtype=8 AND tgname='mdm_cohort_source_movement_delete' AND tgoldtable='changed_rows')))))),
 count(*) FROM mdm_cohort_source_registry r WHERE 'public.'||r.source_name<>$1`, historySource).Scan(&split, &unsplit, &batched, &sources); err != nil {
		t.Fatal(err)
	}
	// managed_endpoints, mdm_enrolments and posture_verdict_states.
	if split != 3 || batched != 9 || unsplit != sources-12 {
		t.Fatalf("trigger shape: split=%d unsplit=%d batched=%d sources=%d", split, unsplit, batched, sources)
	}
}

func holdSourceLock(t *testing.T, h *testdb.Harness) pgx.Tx {
	t.Helper()
	ctx := t.Context()
	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Rollback(context.WithoutCancel(ctx)) })
	if _, err = writer.Exec(ctx, `UPDATE device_fact_heads SET accepted_at=accepted_at`); err != nil {
		t.Fatal(err)
	}
	return writer
}

func TestPublishRetriesWhenSourceLockIsBusy(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	writer := holdSourceLock(t, h)
	attempts := 0
	service.beforeFence = func(ctx context.Context, _ pgx.Tx) error {
		attempts++
		if attempts == 2 {
			return writer.Rollback(ctx)
		}
		return nil
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatalf("publish after a busy source lock: %v (attempts %d)", err, attempts)
	}
	if attempts != 2 {
		t.Fatalf("attempts=%d, want 2", attempts)
	}
}

func TestPublishStopsRetryingWhenSourceLockStaysBusy(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	holdSourceLock(t, h)
	attempts := 0
	service.beforeFence = func(context.Context, pgx.Tx) error {
		attempts++
		return nil
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish under a held source lock=%v, want conflict", err)
	}
	if attempts != 5 {
		t.Fatalf("attempts=%d, want 5", attempts)
	}
	assertNoPublication(ctx, t, h.ApplicationPool())
}

// Only the fence's own NOWAIT refusal is retried. The same SQLSTATE from any
// other statement returns at once.
func TestPublishDoesNotRetryAnotherLockRefusal(t *testing.T) {
	t.Parallel()
	service, _, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	attempts := 0
	service.beforeFence = func(context.Context, pgx.Tx) error {
		attempts++
		return &pgconn.PgError{Code: "55P03"}
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err == nil {
		t.Fatal("refused publication succeeded")
	}
	if attempts != 1 {
		t.Fatalf("attempts=%d, want 1", attempts)
	}
}

func TestWithdrawAllRetriesWhenSourceLockIsBusy(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(request.Workloads[0].SourceID)
	direct := withdrawalDevice(t, h, owner, "server")
	if err = engine.Assign(ctx, declaration, direct); err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	writer := holdSourceLock(t, h)
	attempts := 0
	withdrawer.beforeFence = func(ctx context.Context, _ pgx.Tx) error {
		attempts++
		if attempts == 2 {
			return writer.Rollback(ctx)
		}
		return nil
	}
	if _, err = withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID}, "withdraw-all-busy-lock-key-1"); err != nil {
		t.Fatalf("withdraw after a busy source lock: %v (attempts %d)", err, attempts)
	}
	if attempts != 2 {
		t.Fatalf("attempts=%d, want 2", attempts)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration); got != 0 {
		t.Fatalf("assignments left=%d", got)
	}
}

// The index-usable predicate must give the snapshot-visibility answer for a
// committed-before row, a writer open at the snapshot and a later writer.
func TestFenceMovementCheckUsesWriterIndexAndMatchesSnapshotVisibility(t *testing.T) {
	t.Parallel()
	_, h, _, _, enrolment := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	move := func(q interface {
		Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	}, version string) {
		t.Helper()
		if _, err := q.Exec(ctx, `UPDATE mdm_devices SET os_version=$2 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment, version); err != nil {
			t.Fatal(err)
		}
	}
	move(pool, "27.0.1")
	open, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = open.Rollback(ctx) }()
	move(open, "27.0.2")
	var snapshot string
	if err = pool.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	if err = open.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	move(pool, "27.0.3")
	var invisible, matched, total int
	if err = pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT pg_visible_in_snapshot(writer_xid,$1::pg_snapshot)),
 count(*) FILTER (WHERE writer_xid>=pg_snapshot_xmax($1::pg_snapshot) OR writer_xid=ANY(ARRAY(SELECT pg_snapshot_xip($1::pg_snapshot)))),
 count(*) FROM mdm_cohort_source_movements`, snapshot).Scan(&invisible, &matched, &total); err != nil {
		t.Fatal(err)
	}
	if invisible != 2 || matched != invisible || total <= invisible {
		t.Fatalf("invisible=%d matched=%d total=%d", invisible, matched, total)
	}
	var moved bool
	if err = pool.QueryRow(ctx, movedSinceSnapshotSQL, snapshot).Scan(&moved); err != nil || !moved {
		t.Fatalf("moved=%v err=%v", moved, err)
	}
	var current string
	if err = pool.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&current); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, movedSinceSnapshotSQL, current).Scan(&moved); err != nil || moved {
		t.Fatalf("moved against a current snapshot=%v err=%v", moved, err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, `EXPLAIN `+strings.ReplaceAll(movedSinceSnapshotSQL, "$1::pg_snapshot", "'"+snapshot+"'::pg_snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	plan := strings.Join(lines, "\n")
	if strings.Contains(plan, "Seq Scan on mdm_cohort_source_movements") || strings.Count(plan, "mdm_cohort_source_movements_xid_idx") < 2 {
		t.Fatalf("fence does not use the writer index on both branches:\n%s", plan)
	}
}
