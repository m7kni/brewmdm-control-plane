package maintenance

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type recordingExternalMetadataStore struct {
	provider            externaldevicemetadata.Provider
	configurationID     uuid.UUID
	snapshotID, syncRun uuid.UUID
}

func (store *recordingExternalMetadataStore) Sync(_ context.Context, provider externaldevicemetadata.Provider, configurationID, snapshotID, syncRunID uuid.UUID, _ time.Time) error {
	store.provider, store.configurationID, store.snapshotID, store.syncRun = provider, configurationID, snapshotID, syncRunID
	return nil
}

type externalMetadataProvider struct{}

func (externalMetadataProvider) Kind() string {
	return externaldevicemetadata.ProviderKindMicrosoftIntuneGraph
}
func (externalMetadataProvider) Inventory(context.Context, uuid.UUID, uuid.UUID, time.Time) ([]externaldevicemetadata.ExternalDeviceRecord, error) {
	return nil, nil
}

func TestExternalDeviceMetadataTaskPassesSchedulerRunIdentityToReadOnlyStore(t *testing.T) {
	configurationID, runID := uuid.New(), uuid.New()
	store := &recordingExternalMetadataStore{}
	task := ExternalDeviceMetadataTask{Store: store, Provider: externalMetadataProvider{}, ProviderConfigurationID: configurationID}
	if task.Domain() != DomainExternalDeviceMetadata {
		t.Fatalf("domain = %q", task.Domain())
	}
	if err := task.Run(context.Background(), runID.String(), 1); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if store.provider == nil || store.configurationID != configurationID || store.snapshotID == uuid.Nil || store.syncRun != runID {
		t.Fatalf("sync invocation provider=%T configuration=%s snapshot=%s run=%s", store.provider, store.configurationID, store.snapshotID, store.syncRun)
	}
	if err := task.Run(context.Background(), strings.ToUpper(uuid.NewString()), 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("noncanonical run identity error = %v", err)
	}
}

func TestSchedulerPersistsExternalDeviceMetadataDomainRun(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	task := &receiptTask{pool: harness.ApplicationPool(), domain: DomainExternalDeviceMetadata}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainExternalDeviceMetadata, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}

	ran, err := scheduler.RunOnce(ctx)
	if err != nil || !ran {
		t.Fatalf("RunOnce ran=%t err=%v", ran, err)
	}
	var domain string
	if err := harness.ApplicationPool().QueryRow(ctx,
		`SELECT domain FROM maintenance_domain_runs WHERE run_id = $1`, task.ids()[0]).Scan(&domain); err != nil {
		t.Fatalf("read external metadata run: %v", err)
	}
	if domain != string(DomainExternalDeviceMetadata) {
		t.Fatalf("persisted domain = %q", domain)
	}
}

func TestExternalDeviceMetadataConstraintMigrationPreservesSchedulerRows(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	admin := harness.AdminPool()
	for _, statement := range []string{`
ALTER TABLE maintenance_domain_cursors
  DROP CONSTRAINT maintenance_domain_cursors_domain_check,
  ADD CONSTRAINT maintenance_domain_cursors_domain_check
    CHECK (domain IN ('retention','transient','invitation','quota'))`, `
ALTER TABLE maintenance_domain_runs
  DROP CONSTRAINT maintenance_domain_runs_domain_check,
  ADD CONSTRAINT maintenance_domain_runs_domain_check
	  CHECK (domain IN ('retention','transient','invitation','quota'))`} {
		if _, err := admin.Exec(ctx, statement); err != nil {
			t.Fatalf("restore prior constraints: %v", err)
		}
	}
	if _, err := admin.Exec(ctx, `INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at)
VALUES ('quota', clock_timestamp(), clock_timestamp() + interval '1 hour')`); err != nil {
		t.Fatalf("seed cursor row: %v", err)
	}
	if _, err := admin.Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at)
VALUES ($1, 'quota', clock_timestamp())`, uuid.New()); err != nil {
		t.Fatalf("seed run row: %v", err)
	}
	migration, err := os.ReadFile("../../db/schema/000000000151_maintenance_external_device_metadata.sql") // #nosec G304 -- static test-owned migration path.
	if err != nil {
		t.Fatalf("read migration 151: %v", err)
	}
	parts := strings.SplitN(string(migration), "ALTER TABLE maintenance_domain_runs", 2)
	if len(parts) != 2 {
		t.Fatal("migration 151 no longer has the two expected ALTER TABLE statements")
	}
	for _, statement := range []string{parts[0], "ALTER TABLE maintenance_domain_runs" + parts[1]} {
		if _, err := admin.Exec(ctx, statement); err != nil {
			t.Fatalf("apply migration 151: %v", err)
		}
	}
	var cursors, runs int
	if err := admin.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM maintenance_domain_cursors WHERE domain = 'quota'),
  (SELECT count(*) FROM maintenance_domain_runs WHERE domain = 'quota')`).Scan(&cursors, &runs); err != nil {
		t.Fatalf("read preserved rows: %v", err)
	}
	if cursors != 1 || runs != 1 {
		t.Fatalf("preserved cursor/run rows = %d/%d, want 1/1", cursors, runs)
	}
}

func TestSchedulerCompletesOneDueDomainAndHonorsCadence(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	task := &receiptTask{pool: harness.ApplicationPool(), domain: DomainQuota}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}

	ran, err := scheduler.RunOnce(ctx)
	if err != nil || !ran || task.count() != 1 {
		t.Fatalf("first RunOnce ran=%t calls=%d err=%v", ran, task.count(), err)
	}
	ran, err = scheduler.RunOnce(ctx)
	if err != nil || ran || task.count() != 1 {
		t.Fatalf("not-due RunOnce ran=%t calls=%d err=%v", ran, task.count(), err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at = clock_timestamp() WHERE domain = 'quota'`); err != nil {
		t.Fatalf("make quota due: %v", err)
	}
	ran, err = scheduler.RunOnce(ctx)
	runIDs := task.ids()
	if err != nil || !ran || len(runIDs) != 2 || runIDs[0] == runIDs[1] {
		t.Fatalf("second scheduled RunOnce ran=%t calls=%d ids=%v err=%v", ran, task.count(), runIDs, err)
	}
	var completeRuns int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM maintenance_domain_runs WHERE domain = 'quota' AND completed_at IS NOT NULL`).Scan(&completeRuns); err != nil {
		t.Fatalf("read completed maintenance runs: %v", err)
	}
	if completeRuns != 2 {
		t.Fatalf("completed maintenance runs=%d, want 2", completeRuns)
	}
}

func TestSchedulerRetriesTheExactReleasedRunAfterTaskFailure(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	task := &receiptTask{pool: harness.ApplicationPool(), domain: DomainRetention, failures: 1}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}

	ran, err := scheduler.RunOnce(ctx)
	if !ran || !errors.Is(err, errTaskFailed) || task.count() != 1 {
		t.Fatalf("failing RunOnce ran=%t calls=%d err=%v", ran, task.count(), err)
	}
	ran, err = scheduler.RunOnce(ctx)
	runIDs := task.ids()
	if err != nil || !ran || len(runIDs) != 2 || runIDs[0] != runIDs[1] {
		t.Fatalf("recovered RunOnce ran=%t calls=%d ids=%v err=%v", ran, task.count(), runIDs, err)
	}
	var leased bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT run_id IS NOT NULL OR lease_owner IS NOT NULL FROM maintenance_domain_cursors WHERE domain = 'retention'`).Scan(&leased); err != nil {
		t.Fatalf("read released maintenance cursor: %v", err)
	}
	if leased {
		t.Fatal("completed retry left a run or lease on the maintenance cursor")
	}
}

func TestSchedulerRetriesRecordedSerializationFailureAndLaterSucceeds(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	task := &serializationRetryTask{
		pool:          harness.ApplicationPool(),
		domain:        DomainRetention,
		secondSuccess: make(chan struct{}),
	}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}

	runResult := make(chan error, 1)
	go func() { runResult <- scheduler.Run(ctx) }()
	select {
	case <-task.secondSuccess:
		ids := task.ids()
		if len(ids) != 2 {
			t.Fatalf("retry run IDs = %v, want two task calls", ids)
		}
		if err := waitForMaintenanceRunCompletion(ctx, harness.ApplicationPool(), ids[0]); err != nil {
			t.Fatalf("waiting for scheduler retry completion: %v", err)
		}
		cancel()
	case <-ctx.Done():
		t.Fatalf("waiting for successful scheduler retry: %v", ctx.Err())
	}
	if err := <-runResult; err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if task.count() != 2 {
		t.Fatalf("task calls = %d, want 2", task.count())
	}
	ids := task.ids()
	if len(ids) != 2 || ids[0] != ids[1] {
		t.Fatalf("retry run IDs = %v, want one released run retried", ids)
	}
	var failure string
	if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT last_failure_class
FROM maintenance_domain_runs WHERE run_id = $1`, ids[0]).Scan(&failure); err != nil {
		t.Fatalf("read recorded failure: %v", err)
	}
	if failure != string(failureTask) {
		t.Fatalf("failure class = %q, want %q", failure, failureTask)
	}
}

// This is the stage failure class driven through the real maintenance task.
// The first scheduler invocation loses the endpoint lock race on every bounded
// Reconcile attempt, records and releases its run, and returns a task failure.
// The scheduler must then retry that same run and let the next reconciliation
// publish the high correlation. The competitor follows the live poll shape:
// SELECT ... FOR UPDATE, the repeatable-read fixture blocks at the explicit
// endpoint fence before the FK check, and the competitor commits its update.
func TestSchedulerRetriesRealCorrelationSerializationFailureAndLaterSucceeds(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	harness := startMaintenanceSchema(t)
	endpointID, observationID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, 'endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, endpointID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
		VALUES ($1, $2, clock_timestamp(), clock_timestamp(), $3, '{"hardware":{"serialNumber":"SERIAL","modelIdentifier":"Mac15,6"},"operatingSystem":{"name":"macOS","version":"26.0"}}'::jsonb)`, observationID, endpointID, bytes.Repeat([]byte{0x77}, 32)); err != nil {
		t.Fatalf("seed observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) VALUES ($1, $2, clock_timestamp(), clock_timestamp())`, endpointID, observationID); err != nil {
		t.Fatalf("seed fact head: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, serial_number, model_identifier, operating_system, os_version) VALUES ('channel', 'SERIAL', 'Mac15,6', 'macOS', '26.0')`); err != nil {
		t.Fatalf("seed MDM device: %v", err)
	}

	insertGate := newCorrelationInsertGate(correlationReconcileAttempts)
	servicePoolConfig := harness.ApplicationPool().Config()
	servicePoolConfig.ConnConfig.Tracer = insertGate
	servicePool, err := pgxpool.NewWithConfig(ctx, servicePoolConfig)
	if err != nil {
		t.Fatalf("open traced service pool: %v", err)
	}
	t.Cleanup(servicePool.Close)
	if err := servicePool.Ping(ctx); err != nil {
		t.Fatalf("ping traced service pool: %v", err)
	}
	service, err := deviceread.NewService(servicePool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	task := newCorrelationSchedulerTask(harness.ApplicationPool(), service, endpointID, insertGate)
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}

	var delays []time.Duration
	runResult := make(chan error, 1)
	go func() {
		runResult <- scheduler.run(ctx, func(_ context.Context, delay time.Duration) bool {
			delays = append(delays, delay)
			return true
		})
	}()
	runFinished := false
	defer func() {
		if runFinished {
			return
		}
		cancel()
		select {
		case err := <-runResult:
			if err != nil {
				t.Errorf("scheduler cleanup error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("scheduler goroutine did not stop during test cleanup")
		}
	}()

	select {
	case <-task.secondSuccess:
	case <-ctx.Done():
		t.Fatalf("scheduler never reached the later successful reconciliation: %v", ctx.Err())
	}
	ids := task.ids()
	if len(ids) != 2 || ids[0] != ids[1] {
		t.Fatalf("scheduler run IDs = %v, want one released run retried", ids)
	}
	if err := waitForMaintenanceRunCompletion(ctx, harness.ApplicationPool(), ids[1]); err != nil {
		t.Fatalf("wait for successful maintenance completion: %v", err)
	}
	cancel()
	if err := <-runResult; err != nil {
		t.Fatalf("scheduler run error = %v", err)
	}
	runFinished = true
	if len(delays) != 0 {
		t.Fatalf("store retry delays = %v, want none for a task failure", delays)
	}
	if insertGate.serializationFailures != correlationReconcileAttempts {
		t.Fatalf("real SQLSTATE 40001 failures = %d, want %d", insertGate.serializationFailures, correlationReconcileAttempts)
	}
	if task.races() != correlationReconcileAttempts {
		t.Fatalf("real endpoint races = %d, want %d", task.races(), correlationReconcileAttempts)
	}
	var status, confidence string
	var agentDeviceID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT status, confidence, agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id = 'channel'`).Scan(&status, &confidence, &agentDeviceID); err != nil {
		t.Fatalf("read successful correlation: %v", err)
	}
	if status != mdm.CorrelationHigh || confidence != "high" || agentDeviceID != endpointID {
		t.Fatalf("successful correlation = %s/%s/%s", status, confidence, agentDeviceID)
	}
}

func TestSchedulerContinuesPastBoundedRecordedTaskFailures(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	task := &receiptTask{
		pool: harness.ApplicationPool(), domain: DomainRetention,
		failures: maximumConsecutiveFailures + 1, callDelay: 100 * time.Millisecond,
		successfulRuns: make(chan string, 1),
	}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	scheduler.failureBackoffBase = 5 * time.Millisecond
	// The deadline is only a stuck-test watchdog. Normal completion is driven
	// by the expected backoffs, successful receipt, and persisted completion.
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	runResult := make(chan error, 1)
	go func() {
		runResult <- scheduler.Run(runCtx)
	}()
	runFinished := false
	defer func() {
		if runFinished {
			return
		}
		cancel()
		select {
		case err := <-runResult:
			if err != nil {
				t.Errorf("scheduler cleanup error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("scheduler goroutine did not stop during test cleanup")
		}
	}()

	var successfulRunID string
	select {
	case successfulRunID = <-task.successfulRuns:
	case <-runCtx.Done():
		t.Fatalf("scheduler never reached the successful retry: %v", runCtx.Err())
	}
	if task.count() != maximumConsecutiveFailures+2 {
		t.Fatalf("task calls before stopping = %d, want %d", task.count(), maximumConsecutiveFailures+2)
	}
	if err := waitForMaintenanceRunCompletion(ctx, harness.ApplicationPool(), successfulRunID); err != nil {
		t.Fatalf("wait for successful maintenance completion: %v", err)
	}
	cancel()
	if err := <-runResult; err != nil {
		t.Fatalf("run error = %v", err)
	}
	runFinished = true
	if task.count() != maximumConsecutiveFailures+2 {
		t.Fatalf("task calls = %d, want %d", task.count(), maximumConsecutiveFailures+2)
	}
	var completed int
	if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM maintenance_domain_runs WHERE completed_at IS NOT NULL`).Scan(&completed); err != nil {
		t.Fatalf("read completed retry: %v", err)
	}
	if completed != 1 {
		t.Fatalf("completed retry runs = %d, want 1", completed)
	}
}

func TestSchedulerRunsTransientAfterOtherDueDomains(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startMaintenanceSchema(t).ApplicationPool()
	transient := &receiptTask{pool: pool, domain: DomainTransient}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{
		{Domain: DomainTransient, Cadence: time.Hour, BatchSize: 1},
		{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1},
		{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 1},
	}, []Task{
		&receiptTask{pool: pool, domain: DomainQuota},
		&receiptTask{pool: pool, domain: DomainRetention},
		transient,
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
			t.Fatalf("run other due domain: ran=%t, err=%v", ran, err)
		}
		if transient.count() != 0 {
			t.Fatal("transient ran before other due domains")
		}
	}
	if ran, err := scheduler.RunOnce(ctx); !ran || err != nil || transient.count() != 1 {
		t.Fatalf("run last due domain: ran=%t, transient calls=%d, err=%v", ran, transient.count(), err)
	}
}

func TestSchedulerFailingDomainDoesNotStarveLaterDomains(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	pool := harness.ApplicationPool()
	failing := &receiptTask{pool: pool, domain: DomainInvitation, failures: 1000}
	later := &receiptTask{pool: pool, domain: DomainQuota}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{
		{Domain: DomainInvitation, Cadence: time.Hour, BatchSize: 1},
		{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 1},
	}, []Task{failing, later})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := scheduler.Run(ctx); err != nil {
		t.Fatal(err)
	}
	var completed int
	if err := harness.AdminPool().QueryRow(context.Background(), `SELECT count(*) FROM maintenance_domain_runs r JOIN maintenance_test_receipts receipt ON receipt.run_id = r.run_id WHERE r.domain = 'quota' AND r.completed_at IS NOT NULL`).Scan(&completed); err != nil {
		t.Fatal(err)
	}
	if completed != 1 || later.count() != 1 {
		t.Fatalf("later domain completed=%d calls=%d, want one receipt and completion", completed, later.count())
	}
	if failing.count() > 3 {
		t.Fatalf("failing domain calls=%d, want at most 3", failing.count())
	}
}

func TestTaskFailureBackoffDoublesAndClamps(t *testing.T) {
	for _, tc := range []struct {
		failures      int
		cadence, want time.Duration
	}{
		{1, time.Hour, time.Second},
		{2, time.Hour, 2 * time.Second},
		{3, time.Hour, 4 * time.Second},
		{30, 3 * time.Second, 3 * time.Second},
		{1000, time.Duration(1<<63 - 1), time.Duration(1<<63 - 1)},
	} {
		if got := taskFailureBackoff(time.Second, tc.cadence, tc.failures); got != tc.want {
			t.Errorf("failures=%d cadence=%v: got %v, want %v", tc.failures, tc.cadence, got, tc.want)
		}
	}
}

func TestSchedulerEndsAfterBoundedConsecutiveStoreFailures(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	scheduler, err := NewScheduler(pool, time.Minute,
		[]Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{&receiptTask{pool: pool, domain: DomainRetention}})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	pool.Close()
	var delays []time.Duration
	err = scheduler.run(ctx, func(_ context.Context, delay time.Duration) bool {
		delays = append(delays, delay)
		return true
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("run error = %v, want maintenance unavailable", err)
	}
	wantDelays := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
	if !slices.Equal(delays, wantDelays) {
		t.Fatalf("retry delays = %v, want %v", delays, wantDelays)
	}
}

func TestSchedulerRecordsInterruptedBeforeReclaimingExpiredLease(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	task := &receiptTask{pool: harness.ApplicationPool(), domain: DomainQuota}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	runID, abandonedOwner := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at)
VALUES ($1, 'quota', clock_timestamp() - interval '2 hours')`, runID); err != nil {
		t.Fatalf("seed abandoned run: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at, run_id, lease_owner, lease_expires_at)
VALUES ('quota', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour', $1, $2, clock_timestamp() - interval '1 minute')`, runID, abandonedOwner); err != nil {
		t.Fatalf("seed abandoned cursor: %v", err)
	}

	ran, err := scheduler.RunOnce(ctx)
	if err != nil || !ran {
		t.Fatalf("RunOnce() ran=%t error=%v", ran, err)
	}
	if ids := task.ids(); len(ids) != 1 || ids[0] != runID.String() {
		t.Fatalf("reclaimed run IDs=%v, want %s", ids, runID)
	}
	var failure string
	var failedAt, completedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_failure_class, last_failed_at, completed_at
FROM maintenance_domain_runs WHERE run_id = $1`, runID).Scan(&failure, &failedAt, &completedAt); err != nil {
		t.Fatalf("read reclaimed run: %v", err)
	}
	if failure != string(failureInterrupted) || failedAt.IsZero() || completedAt.Before(failedAt) {
		t.Fatalf("reclaimed run failure=%q failed=%s completed=%s", failure, failedAt, completedAt)
	}
}

func TestConcurrentSchedulersClaimOneDueDomain(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	task := &receiptTask{pool: harness.ApplicationPool(), domain: DomainTransient}
	schedules := []Schedule{{Domain: DomainTransient, Cadence: time.Hour, BatchSize: 1}}
	first, err := NewScheduler(harness.ApplicationPool(), time.Minute, schedules, []Task{task})
	if err != nil {
		t.Fatalf("first scheduler: %v", err)
	}
	second, err := NewScheduler(harness.ApplicationPool(), time.Minute, schedules, []Task{task})
	if err != nil {
		t.Fatalf("second scheduler: %v", err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, scheduler := range []*Scheduler{first, second} {
		go func(scheduler *Scheduler) {
			<-start
			_, err := scheduler.RunOnce(ctx)
			results <- err
		}(scheduler)
	}
	close(start)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("concurrent scheduler: %v", err)
		}
	}
	if task.count() != 1 {
		t.Fatalf("concurrent schedulers invoked task %d times, want 1", task.count())
	}
}

func TestSchedulerRetainsOwnershipWhileTaskCrossesItsOriginalLease(t *testing.T) {
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	task := newLeaseProbeTask(harness.ApplicationPool(), DomainQuota)
	lease := 600 * time.Millisecond
	schedules := []Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 1}}
	first, err := NewScheduler(harness.ApplicationPool(), lease, schedules, []Task{task})
	if err != nil {
		t.Fatalf("first scheduler: %v", err)
	}
	second, err := NewScheduler(harness.ApplicationPool(), lease, schedules, []Task{task})
	if err != nil {
		t.Fatalf("second scheduler: %v", err)
	}
	firstResult := make(chan struct {
		ran bool
		err error
	}, 1)
	go func() {
		ran, err := first.RunOnce(ctx)
		firstResult <- struct {
			ran bool
			err error
		}{ran: ran, err: err}
	}()
	<-task.firstStarted

	var originalLeaseExpiry time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT lease_expires_at
FROM maintenance_domain_cursors WHERE domain = 'quota'`).Scan(&originalLeaseExpiry); err != nil {
		t.Fatalf("read original lease expiry: %v", err)
	}
	deadline := time.Now().Add(2 * lease)
	for {
		var originalLeaseExpired bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp() >= $1`, originalLeaseExpiry).Scan(&originalLeaseExpired); err != nil {
			t.Fatalf("wait for original lease expiry: %v", err)
		}
		if originalLeaseExpired {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("database clock did not cross the original lease expiry")
		}
		time.Sleep(10 * time.Millisecond)
	}

	secondRan, secondErr := second.RunOnce(ctx)
	close(task.releaseFirst)
	result := <-firstResult
	if secondErr != nil || secondRan {
		t.Fatalf("second scheduler took over a healthy running task: ran=%t err=%v", secondRan, secondErr)
	}
	if !result.ran || result.err != nil {
		t.Fatalf("original scheduler completion ran=%t err=%v", result.ran, result.err)
	}
	if task.count() != 1 {
		t.Fatalf("task executions=%d, want 1", task.count())
	}
}

func TestSchedulerBoundsLeaseReleaseAfterTaskCancellation(t *testing.T) {
	harness := startMaintenanceSchema(t)
	ctx, cancel := context.WithCancel(context.Background())
	task := &cancellationTask{domain: DomainRetention, started: make(chan struct{})}
	lease := 300 * time.Millisecond
	scheduler, err := NewScheduler(harness.ApplicationPool(), lease,
		[]Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := scheduler.RunOnce(ctx)
		result <- err
	}()
	<-task.started

	lock, err := harness.ApplicationPool().Begin(context.Background())
	if err != nil {
		t.Fatalf("begin cursor lock: %v", err)
	}
	if _, err := lock.Exec(context.Background(), `SELECT domain FROM maintenance_domain_cursors
WHERE domain = 'retention' FOR UPDATE`); err != nil {
		_ = lock.Rollback(context.Background())
		t.Fatalf("lock maintenance cursor: %v", err)
	}
	cancel()

	timedOut := false
	select {
	case err = <-result:
	case <-time.After(3 * lease):
		timedOut = true
	}
	if rollbackErr := lock.Rollback(context.Background()); rollbackErr != nil {
		t.Fatalf("release cursor lock: %v", rollbackErr)
	}
	if timedOut {
		terminalErr := <-result
		t.Fatalf("scheduler shutdown remained blocked on detached lease release (terminal error: %v)", terminalErr)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunOnce error=%v, want context cancellation", err)
	}
}

var errTaskFailed = errors.New("task failed")

type receiptTask struct {
	pool           *pgxpool.Pool
	domain         Domain
	failures       int
	failure        error
	callDelay      time.Duration
	mu             sync.Mutex
	runIDs         []string
	successfulRuns chan string
}

type serializationRetryTask struct {
	pool          *pgxpool.Pool
	domain        Domain
	secondSuccess chan struct{}
	mu            sync.Mutex
	runIDs        []string
}

const correlationReconcileAttempts = 3

type correlationSchedulerTask struct {
	pool          *pgxpool.Pool
	service       *deviceread.Service
	endpointID    uuid.UUID
	insertGate    *correlationInsertGate
	secondSuccess chan struct{}
	mu            sync.Mutex
	calls         int
	runIDs        []string
	raceCount     int
}

func newCorrelationSchedulerTask(pool *pgxpool.Pool, service *deviceread.Service, endpointID uuid.UUID, insertGate *correlationInsertGate) *correlationSchedulerTask {
	return &correlationSchedulerTask{pool: pool, service: service, endpointID: endpointID, insertGate: insertGate, secondSuccess: make(chan struct{})}
}

func (task *correlationSchedulerTask) Domain() Domain { return DomainRetention }

func (task *correlationSchedulerTask) Run(ctx context.Context, runID string, _ int) error {
	task.mu.Lock()
	task.calls++
	call := task.calls
	task.runIDs = append(task.runIDs, runID)
	task.mu.Unlock()
	if call == 1 {
		reconciled := make(chan error, 1)
		go func() { reconciled <- task.service.Reconcile(ctx) }()
		raceErr := task.runEndpointRaces(ctx)
		select {
		case reconcileErr := <-reconciled:
			if raceErr != nil {
				return raceErr
			}
			return reconcileErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	err := task.service.Reconcile(ctx)
	if call == 2 && err == nil {
		close(task.secondSuccess)
	}
	return err
}

func (task *correlationSchedulerTask) runEndpointRaces(ctx context.Context) error {
	for attempt := 0; attempt < correlationReconcileAttempts; attempt++ {
		select {
		case <-task.insertGate.ready:
		case <-ctx.Done():
			return ctx.Err()
		}
		poll, err := task.pool.Begin(ctx)
		if err != nil {
			return err
		}
		committed := false
		err = func() error {
			defer func() {
				if !committed {
					_ = poll.Rollback(context.WithoutCancel(ctx))
				}
			}()
			var locked uuid.UUID
			if err := poll.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id = $1 FOR UPDATE`, task.endpointID).Scan(&locked); err != nil {
				return err
			}
			select {
			case task.insertGate.allow <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			if err := waitForCorrelationBlockedBackend(ctx, task.pool); err != nil {
				return err
			}
			if _, err := poll.Exec(ctx, `UPDATE managed_endpoints SET last_seen_at = clock_timestamp() WHERE id = $1`, task.endpointID); err != nil {
				return err
			}
			if err := poll.Commit(ctx); err != nil {
				return err
			}
			committed = true
			task.mu.Lock()
			task.raceCount++
			task.mu.Unlock()
			return nil
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

// Reproduce the original repeatable-read isolation only for the three
// losing transactions. The endpoint fence now precedes INSERT. Pause there
// so PostgreSQL itself still raises 40001 on the real competing poll.
// The successful retry uses the production read-committed isolation.
type correlationInsertGate struct {
	ready                 chan struct{}
	allow                 chan struct{}
	mu                    sync.Mutex
	starts                int
	racedInserts          int
	serializationFailures int
}

func newCorrelationInsertGate(racedInserts int) *correlationInsertGate {
	return &correlationInsertGate{ready: make(chan struct{}), allow: make(chan struct{}), racedInserts: racedInserts}
}

func (gate *correlationInsertGate) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !strings.Contains(data.SQL, "FROM managed_endpoints /* mdm_agent_device_correlations */") {
		return ctx
	}
	gate.mu.Lock()
	start := gate.starts
	gate.starts++
	gate.mu.Unlock()
	if start < gate.racedInserts {
		select {
		case gate.ready <- struct{}{}:
		case <-ctx.Done():
			return ctx
		}
		select {
		case <-gate.allow:
		case <-ctx.Done():
		}
	}
	return ctx
}

func (gate *correlationInsertGate) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.CommandTag.String() == "BEGIN" {
		gate.mu.Lock()
		losing := gate.starts < gate.racedInserts
		gate.mu.Unlock()
		if losing {
			// Use the underlying connection to avoid recursively invoking the tracer.
			if _, err := conn.PgConn().Exec(ctx, `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ`).ReadAll(); err != nil {
				return
			}
		}
	}
	var failure *pgconn.PgError
	if errors.As(data.Err, &failure) && failure.Code == "40001" {
		gate.mu.Lock()
		gate.serializationFailures++
		gate.mu.Unlock()
	}
}

func (task *correlationSchedulerTask) ids() []string {
	task.mu.Lock()
	defer task.mu.Unlock()
	return append([]string(nil), task.runIDs...)
}

func (task *correlationSchedulerTask) races() int {
	task.mu.Lock()
	defer task.mu.Unlock()
	return task.raceCount
}

func waitForCorrelationBlockedBackend(ctx context.Context, pool *pgxpool.Pool) error {
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		var blocked int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query ILIKE '%mdm_agent_device_correlations%'`).Scan(&blocked); err != nil {
			return err
		}
		if blocked > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("the correlation write never blocked on the endpoint lock")
		case <-poll.C:
		}
	}
}

func waitForMaintenanceRunCompletion(ctx context.Context, pool *pgxpool.Pool, runID string) error {
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		var complete bool
		if err := pool.QueryRow(ctx, `SELECT completed_at IS NOT NULL FROM maintenance_domain_runs WHERE run_id = $1`, runID).Scan(&complete); err != nil {
			return err
		}
		if complete {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("maintenance run did not complete")
		case <-poll.C:
		}
	}
}

func (task *serializationRetryTask) Domain() Domain { return task.domain }

func (task *serializationRetryTask) Run(ctx context.Context, runID string, _ int) error {
	task.mu.Lock()
	task.runIDs = append(task.runIDs, runID)
	call := len(task.runIDs)
	task.mu.Unlock()
	if call == 1 {
		return &pgconn.PgError{Code: "40001"}
	}
	if _, err := task.pool.Exec(ctx, `INSERT INTO maintenance_test_receipts (run_id) VALUES ($1)`, runID); err != nil {
		return err
	}
	close(task.secondSuccess)
	return nil
}

func (task *serializationRetryTask) count() int {
	task.mu.Lock()
	defer task.mu.Unlock()
	return len(task.runIDs)
}

func (task *serializationRetryTask) ids() []string {
	task.mu.Lock()
	defer task.mu.Unlock()
	return append([]string(nil), task.runIDs...)
}

type leaseProbeTask struct {
	pool         *pgxpool.Pool
	domain       Domain
	firstStarted chan struct{}
	releaseFirst chan struct{}
	mu           sync.Mutex
	calls        int
}

type cancellationTask struct {
	domain  Domain
	started chan struct{}
}

func (task *cancellationTask) Domain() Domain { return task.domain }

func (task *cancellationTask) Run(ctx context.Context, _ string, _ int) error {
	close(task.started)
	<-ctx.Done()
	return ctx.Err()
}

func newLeaseProbeTask(pool *pgxpool.Pool, domain Domain) *leaseProbeTask {
	return &leaseProbeTask{
		pool:         pool,
		domain:       domain,
		firstStarted: make(chan struct{}),
		releaseFirst: make(chan struct{}),
	}
}

func (task *leaseProbeTask) Domain() Domain { return task.domain }

func (task *leaseProbeTask) Run(ctx context.Context, runID string, _ int) error {
	task.mu.Lock()
	task.calls++
	call := task.calls
	task.mu.Unlock()
	if call == 1 {
		close(task.firstStarted)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-task.releaseFirst:
		}
	}
	_, err := task.pool.Exec(ctx, `INSERT INTO maintenance_test_receipts (run_id) VALUES ($1) ON CONFLICT DO NOTHING`, runID)
	return err
}

func (task *leaseProbeTask) count() int {
	task.mu.Lock()
	defer task.mu.Unlock()
	return task.calls
}

func (task *receiptTask) Domain() Domain { return task.domain }

func (task *receiptTask) Run(ctx context.Context, runID string, _ int) error {
	task.mu.Lock()
	task.runIDs = append(task.runIDs, runID)
	fail := task.failures > 0
	if fail {
		task.failures--
	}
	callDelay := task.callDelay
	task.mu.Unlock()
	if callDelay > 0 {
		timer := time.NewTimer(callDelay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	if fail {
		if task.failure != nil {
			return task.failure
		}
		return errTaskFailed
	}
	_, err := task.pool.Exec(ctx, `INSERT INTO maintenance_test_receipts (run_id) VALUES ($1) ON CONFLICT DO NOTHING`, runID)
	if err == nil && task.successfulRuns != nil {
		task.successfulRuns <- runID
	}
	return err
}

func (task *receiptTask) count() int {
	task.mu.Lock()
	defer task.mu.Unlock()
	return len(task.runIDs)
}

func (task *receiptTask) ids() []string {
	task.mu.Lock()
	defer task.mu.Unlock()
	return append([]string(nil), task.runIDs...)
}

// startMaintenanceSchema returns a harness holding every db/schema fragment,
// built without the migration ledger, on its own clone of the binary's
// template, with the maintenance receipt probe table added.
func startMaintenanceSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	harness := testdb.StartWithSchema(t, maintenanceSchemaSource(t))
	createMaintenanceReceiptProbe(context.Background(), t, harness)
	return harness
}

// maintenanceSchemaSource builds every db/schema fragment without the
// migration ledger.
func maintenanceSchemaSource(t *testing.T) appschema.Source {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema") // #nosec G304 -- static test-owned schema directory.
	if err != nil {
		t.Fatalf("read schema directory: %v", err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + entry.Name()) // #nosec G304 -- static enumerated test-owned fragment.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", entry.Name(), err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	if _, exists := files["000000000980_mdm_layering.sql"]; !exists {
		files["000000000980_correlation_resolution_fixture.sql"] = &fstest.MapFile{Data: []byte(`CREATE TABLE mdm_correlation_resolutions (
id uuid PRIMARY KEY, device_channel_id varchar(255) NOT NULL,
agent_device_id uuid, resolution text NOT NULL, created_at timestamptz NOT NULL);
GRANT SELECT, INSERT ON mdm_correlation_resolutions TO brewmdm_app;
`)}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build maintenance schema: %v", err)
	}
	return source
}

func createMaintenanceReceiptProbe(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	if _, err := harness.AdminPool().Exec(ctx, `CREATE TABLE maintenance_test_receipts (run_id uuid PRIMARY KEY)`); err != nil {
		t.Fatalf("create maintenance receipt probe: %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `GRANT INSERT ON maintenance_test_receipts TO brewmdm_app`); err != nil {
		t.Fatalf("grant maintenance receipt probe: %v", err)
	}
}
