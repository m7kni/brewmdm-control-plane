package maintenance

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestTransientMaintenanceDeletesExpiredExports(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	user := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New(), uuid.New()}
	for i, id := range ids {
		digest := sha256.Sum256([]byte(id.String()))
		// All expired exports are newer than the transient cutoff; their own expiry controls eligibility.
		hours := []int{-3, -2, -1, 1}[i]
		if _, err := pool.Exec(ctx, `INSERT INTO materialized_export_jobs (id, created_by_user_id, idempotency_digest, model, source_at, row_count, created_at, expires_at) VALUES ($1, $2, $3, 'devices', clock_timestamp() - interval '1 day', 0, clock_timestamp() - interval '1 day', clock_timestamp() + $4 * interval '1 hour')`, id, user, digest[:], hours); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO materialized_export_artifacts (export_id, format, content_digest, content) VALUES ($1, 'json', $2, 'fixture')`, id, digest[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO materialized_export_audit_events (export_id, actor_user_id, model, filter_json, row_count, occurred_at) VALUES ($1, $2, 'devices', '{}', 0, clock_timestamp())`, id, user); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at) VALUES ('export.materialized', $1, $2, clock_timestamp()), ('export.downloaded', $1, $2, clock_timestamp())`, user, id); err != nil {
			t.Fatal(err)
		}
	}
	runID := uuid.NewString()
	task := RetentionTask{TaskDomain: DomainTransient, Service: retention.NewService(pool, maintenanceRetentionAppender{}), Class: retention.TransientAuthDeviceState, Policy: transientRetentionPolicy(2)}
	if err := task.Run(ctx, runID, 10); err != nil {
		t.Fatalf("transient retention task: %v", err)
	}
	for i, id := range ids {
		var jobs, artifacts, details, audit int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM materialized_export_jobs WHERE id=$1), (SELECT count(*) FROM materialized_export_artifacts WHERE export_id=$1), (SELECT count(*) FROM materialized_export_audit_events WHERE export_id=$1), (SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type IN ('export.materialized','export.downloaded'))`, id).Scan(&jobs, &artifacts, &details, &audit); err != nil {
			t.Fatal(err)
		}
		want := 1
		if i < 2 {
			want = 0
		}
		if jobs != want || artifacts != want || details != want || audit != 2 {
			t.Errorf("export %d: jobs=%d artifacts=%d details=%d main audit=%d; want %d,%d,%d,2", i, jobs, artifacts, details, audit, want, want, want)
		}
	}
	var count int64
	if err := pool.QueryRow(ctx, `SELECT affected_count FROM retention_maintenance_receipts WHERE run_id=$1`, runID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Errorf("receipt affected count = %d, want 2", count)
	}
}
