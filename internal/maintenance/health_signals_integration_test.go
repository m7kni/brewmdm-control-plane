package maintenance

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

// A run that did not fill its batch left nothing behind, so it is no backlog.
func TestHealthServiceReportsABacklogOnlyAfterAFullPass(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	fixture := seedMaintenanceHealthProjection(ctx, t, harness)
	service := NewHealthService(harness.ApplicationPool())
	states := func() (retention string) {
		t.Helper()
		view, err := service.Read(ctx, userID.String(), sessionID.String())
		if err != nil {
			t.Fatalf("Read() error = %v", err)
		}
		return view.Domains[2].BacklogState
	}

	// The seeded run removed one row in a batch of one. A full page makes the
	// run take another, so only a full last page leaves a class undrained.
	if got := states(); got != "not-indicated" {
		t.Errorf("retention backlog after a drained run = %q", got)
	}
	class := retention.RawInventoryEvidence
	if _, err := harness.AdminPool().Exec(ctx, `INSERT INTO retention_maintenance_receipts
(run_id, retention_class, policy_authority_revision, policy_authority_fingerprint, cutoff_at, affected_count, completed_at)
SELECT $2, retention_class, policy_authority_revision, policy_authority_fingerprint, cutoff_at, 1, completed_at
FROM retention_maintenance_receipts WHERE run_id = $1`,
		uuid.NewSHA1(fixture.retentionRunID, []byte(class)),
		uuid.NewSHA1(fixture.retentionRunID, []byte(string(class)+"#50"))); err != nil {
		t.Fatal(err)
	}
	if got := states(); got != "possible" {
		t.Errorf("retention backlog after a full last pass = %q, want possible", got)
	}
}

// A source nobody set up has no schedule to be unknown.
func TestHealthServiceShowsAnUnsetMetadataSourceAsNotConfigured(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	due := func() string {
		t.Helper()
		view, err := NewHealthService(harness.ApplicationPool()).Read(ctx, userID.String(), sessionID.String())
		if err != nil {
			t.Fatalf("Read() error = %v", err)
		}
		return view.Domains[0].DueState
	}
	if got := due(); got != "not-configured" {
		t.Errorf("source never set up = %q, want not-configured", got)
	}
	// A schedule left behind by a removed connection is not overdue work.
	if _, err := harness.AdminPool().Exec(ctx, `INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at)
VALUES ('external_device_metadata', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	if got := due(); got != "not-configured" {
		t.Errorf("removed source with an old schedule = %q, want not-configured", got)
	}
	provider := uuid.New()
	if _, err := harness.AdminPool().Exec(ctx, `INSERT INTO external_device_metadata_provider_configurations
(id, provider_kind, tenant_id, client_id, secret_reference, secret_version, enabled, revision, created_at, updated_at, connection_id, cadence_seconds, sealed_credential)
VALUES ($1, 'microsoft_intune_graph', $2, $3, $4, 1, true, 1, clock_timestamp(), clock_timestamp(), $5, 3600, '\x01')`,
		provider, uuid.New(), uuid.New(), "secret://external-device-metadata/"+provider.String(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if got := due(); got != "overdue" {
		t.Errorf("configured source = %q, want overdue", got)
	}
}

// A quota pass is bounded by the counters it examines, not by those it removes,
// so it is unfinished while its cursor says where to go on.
func TestHealthServiceReportsAQuotaBacklogWhileThePassHasACursor(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	const batch = 100
	// In scan order: one spent counter, then enough live ones to leave one
	// beyond the first page.
	if _, err := pool.Exec(ctx, `INSERT INTO admission_resolved_identity_quota_buckets
(bucket_name, identity_class, identity_id, available_tokens, refilled_at, cooldown_until)
SELECT $1, $2, ('00000000-0000-0000-0000-' || lpad(n::text, 12, '0'))::uuid, 0,
	clock_timestamp() - interval '30 days',
	clock_timestamp() + CASE WHEN n = 1 THEN interval '-1 day' ELSE interval '1 day' END
FROM generate_series(1, $3::int) AS n`, string(quota.BucketCatalogueRequestLocalUser), string(quota.IdentityClassAuthenticatedDeviceLocalUser), batch+1); err != nil {
		t.Fatalf("seed quota counters: %v", err)
	}
	controller, err := quota.NewResolvedIdentityMaintenanceController(quota.CatalogueRequestPolicy{LocalUserMaximum: 1, LocalUserWindow: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: batch}},
		[]Task{QuotaPruningTask{Controller: controller, Pool: pool}})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		pass      string
		remaining int
		want      string
	}{{"first page", batch, "possible"}, {"last page", batch, "not-indicated"}} {
		if _, err := pool.Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at = clock_timestamp() WHERE domain = 'quota'`); err != nil {
			t.Fatal(err)
		}
		if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
			t.Fatalf("%s: ran=%t err=%v", step.pass, ran, err)
		}
		var remaining int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM admission_resolved_identity_quota_buckets`).Scan(&remaining); err != nil || remaining != step.remaining {
			t.Fatalf("%s left %d counters, %v; want %d", step.pass, remaining, err, step.remaining)
		}
		view, err := NewHealthService(pool).Read(ctx, userID.String(), sessionID.String())
		if err != nil || view.Domains[1].BacklogState != step.want {
			t.Errorf("%s: quota = %+v, %v; want backlog %q", step.pass, view.Domains, err, step.want)
		}
	}
}
