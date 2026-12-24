package notification

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesReportAStoppedEndpointOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := testdb.StartEmpty(t)
	applyLivenessNotificationSchema(ctx, t, harness)
	pool := harness.ApplicationPool()
	stale := uuid.New()
	if _, err := pool.Exec(ctx, `WITH observed AS (SELECT clock_timestamp() - interval '25 hours' AS at) INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,last_seen_at,first_authoritative_activity_at) SELECT $1,$2,'test','active',gen_random_uuid(),clock_timestamp(),at,at FROM observed`, stale, stale.String()); err != nil {
		t.Fatal(err)
	}

	reported := testdb.RaceTwoNodes(ctx, t, harness, pool, "endpoint_stopped_reporting", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		detector, err := NewLivenessDetector(pool, audit.NewPostgresAppender(), 24*time.Hour)
		if err != nil {
			return 0, err
		}
		return detector.Run(ctx)
	})
	if reported[0]+reported[1] != 1 {
		t.Fatalf("endpoints reported by each node = %v, want one in all", reported)
	}
	var alarms int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='device.stopped-reporting' AND subject_id=$1`, stale).Scan(&alarms); err != nil || alarms != 1 {
		t.Fatalf("stopped-reporting alarms = %d err=%v, want one", alarms, err)
	}
}
