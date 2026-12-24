package maintenance

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
)

func TestFleetAnalyticsRetention(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedRetentionPolicyOwner(ctx, t, h)
	configured := retentionpolicy.NewService(pool)
	current, err := configured.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	runtimePolicy := retention.NewRuntimePolicyService(pool, nil)
	if err := runtimePolicy.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: retention.NewService(pool, audit.NewRetentionMaintenanceAppender()), PolicySource: runtimePolicy, ConfiguredPolicy: configured}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1000}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	device := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
VALUES($1,'sample','test','active',$2,now(),'macos','/opt/homebrew')`, device, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO command_analytics_windows
SELECT $1, now()-age-interval '1 hour',now()-age,false,now() FROM (VALUES(interval '2 days'),(interval '2 hours')) v(age)`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO command_analytics_user_origin_windows SELECT * FROM command_analytics_windows`); err != nil {
		t.Fatal(err)
	}
	run := func(want int) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at=clock_timestamp() WHERE domain='retention'`); err != nil {
			t.Fatal(err)
		}
		if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
			t.Fatalf("ran=%v err=%v", ran, err)
		}
		var owned, user int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM command_analytics_windows),(SELECT count(*) FROM command_analytics_user_origin_windows)`).Scan(&owned, &user); err != nil || owned != want || user != want {
			t.Fatalf("owned=%d user=%d want %d of each, %v", owned, user, want, err)
		}
	}
	run(2)
	change, err := retentionpolicy.NewUpdateRequest(owner.UserID, owner.ID, current.Revision, "analytics-one-day", "Retain one day of analytics", true, map[retentionpolicy.Class]*uint64{retentionpolicy.CommandAnalytics: daysForConfiguredRetentionTest(1)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configured.Update(ctx, change); err != nil {
		t.Fatal(err)
	}
	run(1)
	health := NewHealthService(pool)
	if _, err := health.Read(ctx, owner.UserID, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `DELETE FROM retention_maintenance_receipts WHERE retention_class='command-analytics'`); err != nil {
		t.Fatal(err)
	}
	if _, err := health.Read(ctx, owner.UserID, owner.ID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing analytics receipt accepted: %v", err)
	}
	// An older scheduler never wrote the analytics receipt.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE retention_policy_run_snapshots SET policy=policy-'commandAnalyticsScheduled'`); err != nil {
		t.Fatal(err)
	}
	if _, err := health.Read(ctx, owner.UserID, owner.ID); err != nil {
		t.Fatalf("legacy parent: %v", err)
	}
}
