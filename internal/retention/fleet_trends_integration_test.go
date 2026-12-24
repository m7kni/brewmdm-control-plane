package retention

import (
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestNormalizedHistoryRetentionPrunesDailyAdvisoryEvidence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO daily_fleet_trends(day,metric,dimension,count,observed_at,completeness,reported_count)
 SELECT (sample AT TIME ZONE 'UTC')::date, 'vulnerabilities', 'open', NULL, sample, state, reported
 FROM (VALUES (now()-interval '10 days','partial',3), (now()-interval '9 days','missing',NULL),
              (now(),'partial',1)) AS observations(sample,state,reported)`); err != nil {
		t.Fatal(err)
	}
	service := NewService(pool, &recordingAppender{})
	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: NormalizedInventoryHistory, Policy: testPolicy{window: 24 * time.Hour, batch: 2}})
	if err != nil || result.AffectedCount() != 2 {
		t.Fatalf("prune expired partial and missing rows: %v, %v", result, err)
	}
	var ok bool
	if err := pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(completeness='partial' AND reported_count=1 AND count IS NULL) FROM daily_fleet_trends`).Scan(&ok); err != nil || !ok {
		t.Fatalf("retained partial evidence: %v", err)
	}
}

func TestNormalizedHistoryRetentionPrunesDailyFleetTrendsInBatches(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO daily_fleet_trends (day, metric, dimension, count, observed_at)
SELECT (observed_at AT TIME ZONE 'UTC')::date, 'liveness', 'current', count, observed_at
FROM (VALUES (11, now() - interval '10 days'),
             (12, now() - interval '9 days'),
             (13, now())) AS sample(count, observed_at)`); err != nil {
		t.Fatal(err)
	}
	service := NewService(pool, &recordingAppender{})
	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: NormalizedInventoryHistory, Policy: testPolicy{window: 24 * time.Hour, batch: 1}})
	if err != nil || result.AffectedCount() != 1 {
		t.Fatalf("retention run = %v, %v; want one expired row removed", result, err)
	}
	var remaining int64
	if err := pool.QueryRow(ctx, `SELECT sum(count) FROM daily_fleet_trends`).Scan(&remaining); err != nil || remaining != 25 {
		t.Fatalf("remaining history = %d, %v; want newest two observations", remaining, err)
	}
}
