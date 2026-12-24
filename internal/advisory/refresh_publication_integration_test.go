package advisory

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type countedRefreshMapper struct {
	Mapper
	calls int
}

func (m *countedRefreshMapper) Map(p HomebrewPackage) Mapping {
	m.calls++
	return m.Mapper.Map(p)
}

func TestRefreshMapsDistinctVersionsOncePerRun(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	ids := seedAdvisoryFleet(ctx, t, h, owner.UserID, 4, 1)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE device_homebrew_inventory_current_packages SET facts='{"installed":[{"version":"8.10.1"},{"version":"8.10.2"}]}' WHERE device_id=$1 AND token='curl'`, ids[0]); err != nil {
		t.Fatal(err)
	}
	m := &countedRefreshMapper{Mapper: NewCuratedMapper()}
	svc := NewService(h.ApplicationPool(), m, &fleetProvider{state: ProviderAvailable})
	for i := 1; i <= 2; i++ {
		r, err := svc.Refresh(ctx)
		if err != nil || r.AssessedCount != 17 || r.FindingCount != 8 || m.calls != 5*i {
			t.Fatalf("run %d: assessments=%d findings=%d mapper calls=%d, want 17, 8 and %d: %v", i, r.AssessedCount, r.FindingCount, m.calls, 5*i, err)
		}
	}
}

type refreshPublicationTrace struct {
	afterAssessments     func()
	transitionStatements int
}

func (p *refreshPublicationTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(d.SQL, "INSERT INTO advisory_finding_transitions") {
		p.transitionStatements++
	}
	if f := p.afterAssessments; f != nil && strings.HasPrefix(d.SQL, "INSERT INTO advisory_findings") {
		p.afterAssessments = nil
		f()
	}
	return ctx
}
func (*refreshPublicationTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// A second replica finishes between the first one's assessment and finding
// batches. Its answer must precede the first writer's published sample.
func TestRefreshDoesNotLockPublicationWhileWritingAssessments(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	seedAdvisoryFleet(ctx, t, h, owner.UserID, 3, 2)
	trace := &refreshPublicationTrace{}
	cfg := h.ApplicationPool().Config().Copy()
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	first := NewService(pool, NewCuratedMapper(), &fleetProvider{state: ProviderAvailable})
	other := NewService(h.ApplicationPool(), NewCuratedMapper(), &fleetProvider{state: ProviderAvailable})
	var earlier RefreshReceipt
	trace.afterAssessments = func() {
		var available bool
		var headers, rows int
		err := h.ApplicationPool().QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1,$2),(SELECT count(*) FROM advisory_refreshes),(SELECT count(*) FROM advisory_package_assessments)`, int32(0x4252), int32(0x4144)).Scan(&available, &headers, &rows)
		if err != nil || !available || headers != 0 || rows != 0 {
			t.Errorf("during bulk insert: publication lock available=%t headers=%d assessments=%d: %v", available, headers, rows, err)
			return
		}
		earlier, err = other.Refresh(ctx)
		if err != nil {
			t.Errorf("concurrent refresh: %v", err)
		}
	}
	later, err := first.Refresh(ctx)
	if err != nil || earlier.ID == "" || !later.ProviderAsOf.After(earlier.ProviderAsOf) {
		t.Fatalf("refresh times %v then %v: %v", earlier.ProviderAsOf, later.ProviderAsOf, err)
	}
	var headers, detected, writers int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM advisory_refreshes),
 (SELECT count(*) FROM advisory_finding_transitions WHERE transition_kind='detected'),
 (SELECT count(DISTINCT writer_xid) FROM mdm_cohort_source_movements WHERE source_name='advisory_package_assessments' AND operation='INSERT')`).Scan(&headers, &detected, &writers)
	if err != nil || headers != 2 || detected != 6 || writers != 2 {
		t.Fatalf("headers=%d detections=%d writers=%d: %v", headers, detected, writers, err)
	}
}

// A dump restored into a new cluster keeps the transaction ids of its refreshes
// while the counter starts again lower. Those rows must not look like newer work.
func TestRefreshPublishesOverARestoredTransactionID(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	seedAdvisoryFleet(ctx, t, h, owner.UserID, 3, 2)
	svc := NewService(h.ApplicationPool(), NewCuratedMapper(), &fleetProvider{state: ProviderAvailable})
	if _, err := svc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `ALTER TABLE advisory_refreshes DISABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	tag, err := tx.Exec(ctx, `UPDATE advisory_refreshes SET episode_insert_xid=((pg_current_xact_id()::text::bigint+1000000)::text)::xid8`)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("age the refresh: %d rows: %v", tag.RowsAffected(), err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE advisory_refreshes ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Refresh(ctx); err != nil {
		t.Fatalf("refresh over a restored transaction id: %v", err)
	}
}

// Publication is serial: a refresh must not pass while another holds the lock.
func TestRefreshPublicationWaitsForTheLock(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	seedAdvisoryFleet(ctx, t, h, owner.UserID, 3, 2)
	cfg := h.ApplicationPool().Config().Copy()
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "200ms"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	holder, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_xact_lock($1,$2)`, int32(0x4252), int32(0x4144)); err != nil {
		t.Fatal(err)
	}
	svc := NewService(pool, NewCuratedMapper(), &fleetProvider{state: ProviderAvailable})
	if _, err := svc.Refresh(ctx); err == nil || failureStage(err) != "acquire_lock" {
		t.Fatalf("refresh while another holds the publication lock: %v", err)
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
}

// Both daily capture and refresh use this observation query. Plan the
// stored-row form so the check is independent of fleet size or join order.
func TestFindingObservationReadsPackageProjectionOnce(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	var plan string
	err := h.ApplicationPool().QueryRow(t.Context(), `EXPLAIN (FORMAT JSON, COSTS OFF)
 WITH cutoff AS (SELECT statement_timestamp() AS at,gen_random_uuid() AS refresh_id),
 assessments AS (SELECT * FROM advisory_package_assessments),
 findings AS (SELECT * FROM advisory_findings)`+findingObservation+`
 SELECT * FROM sample`).Scan(&plan)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(plan, `"Relation Name": "device_homebrew_inventory_current_packages"`); n != 1 {
		t.Fatalf("coverage plan reads the current package projection %d times, want 1", n)
	}
}

func TestRefreshBatchesTransitionsWhilePublishing(t *testing.T) {
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	seedAdvisoryFleet(ctx, t, h, owner.UserID, 4, 1)
	trace := &refreshPublicationTrace{}
	cfg := h.ApplicationPool().Config().Copy()
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	provider := &fleetProvider{state: ProviderAvailable}
	svc := NewService(pool, NewCuratedMapper(), provider)
	detected, err := svc.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pkgs, at := fleetPackages(ctx, t, svc)
	resolved, err := svc.persist(ctx, pkgs, at, ProviderResult{State: ProviderAvailable})
	if err != nil {
		t.Fatal(err)
	}
	var detections, resolutions int
	err = pool.QueryRow(ctx, `SELECT
 count(*) FILTER (WHERE refresh_id=$1 AND transition_kind='detected'
 AND severity=CASE advisory_id WHEN 'OSV-A' THEN 'high' WHEN 'OSV-B' THEN 'medium' END
 AND first_detection_known AND resolution_reason IS NULL),
 count(*) FILTER (WHERE refresh_id=$2 AND transition_kind='resolved'
 AND severity IS NULL AND NOT first_detection_known AND resolution_reason='no_longer_reported')
 FROM advisory_finding_transitions WHERE installed_versions='["8.10.1"]'`, detected.ID, resolved.ID).Scan(&detections, &resolutions)
	if err != nil || detections != 8 || resolutions != 8 || trace.transitionStatements != 2 {
		t.Fatalf("detections=%d resolutions=%d statements=%d, want 8,8,2: %v", detections, resolutions, trace.transitionStatements, err)
	}
}
