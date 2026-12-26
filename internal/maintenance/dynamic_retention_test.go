package maintenance

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	email "github.com/m7kni/brewmdm-protocol/go/email"
	endpointlogs "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

func TestRetentionClassesTaskDrainsBacklogWithinOneRun(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	policyService := retention.NewRuntimePolicyService(pool, nil)
	if err := policyService.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	policy := retention.ProtocolRuntimePolicy()
	policy.MaintenanceBatchSize = 2
	policy.Revision = 2
	setRuntimePolicyForMaintenanceTest(ctx, t, harness, policy)
	for i := 0; i < 5; i++ {
		device := uuid.New()
		digest := sha256.Sum256([]byte(device.String()))
		if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, device, "fixture-"+device.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp()-interval '4000 days')`, device, digest[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_payloads (device_id,evidence_digest,compressed_payload,created_at) VALUES ($1,$2,decode('01','hex'),clock_timestamp()-interval '4000 days')`, device, digest[:]); err != nil {
			t.Fatal(err)
		}
	}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: retention.NewService(pool, maintenanceRetentionAppender{}), PolicySource: policyService}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 2}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("RunOnce() = %v, %v", ran, err)
	}
	var parent uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT run_id FROM maintenance_domain_runs WHERE domain='retention'`).Scan(&parent); err != nil {
		t.Fatal(err)
	}
	assert := func() {
		t.Helper()
		var remaining int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM homebrew_inventory_evidence_payloads`).Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if remaining != 0 {
			t.Fatalf("remaining expired payloads = %d, want 0", remaining)
		}
		for i, count := range []int64{2, 2, 1} {
			name := string(retention.RawInventoryEvidence)
			if i > 0 {
				name += "#" + strconv.Itoa(i+1)
			}
			var got int64
			if err := pool.QueryRow(ctx, `SELECT affected_count FROM retention_maintenance_receipts WHERE run_id=$1`, uuid.NewSHA1(parent, []byte(name))).Scan(&got); err != nil || got != count {
				t.Fatalf("receipt %d = %d, %v; want %d", i+1, got, err, count)
			}
		}
		var total int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM retention_maintenance_receipts WHERE retention_class=$1`, retention.RawInventoryEvidence).Scan(&total); err != nil || total != 3 {
			t.Fatalf("receipt count = %d, %v", total, err)
		}
	}
	assert()
	// Reintroduce an eligible payload after the completed run: replay must not
	// turn an already receipted page into another deletion.
	device := uuid.New()
	digest := sha256.Sum256([]byte(device.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,$2,'test','active',gen_random_uuid(),clock_timestamp(),'macos','/opt/homebrew')`, device, "fixture-"+device.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp()-interval '4000 days')`, device, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_payloads (device_id,evidence_digest,compressed_payload,created_at) VALUES ($1,$2,decode('01','hex'),clock_timestamp()-interval '4000 days')`, device, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := task.Run(ctx, parent.String(), 2); err != nil {
		t.Fatal(err)
	}
	var remaining, receipts int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_payloads), (SELECT count(*) FROM retention_maintenance_receipts WHERE retention_class=$1)`, retention.RawInventoryEvidence).Scan(&remaining, &receipts); err != nil || remaining != 1 || receipts != 3 {
		t.Fatalf("replay remaining=%d receipts=%d error=%v, want 1 and 3", remaining, receipts, err)
	}
}

// seedExpiredRetentionBacklog creates independent, old payloads on one synthetic endpoint.
func seedExpiredRetentionBacklog(t *testing.T, harness *testdb.Harness, count int) {
	t.Helper()
	ctx := context.Background()
	pool := harness.ApplicationPool()
	device := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,$2,'test','active',gen_random_uuid(),clock_timestamp(),'macos','/opt/homebrew')`, device, "fixture-"+device.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at)
SELECT $1, decode(md5(n::text)||md5(n::text),'hex'), 'gzip', 1, clock_timestamp()-interval '4000 days' FROM generate_series(1,$2::int) n`, device, count); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_payloads (device_id,evidence_digest,compressed_payload,created_at)
SELECT device_id,evidence_digest,decode('01','hex'),created_at FROM homebrew_inventory_evidence_descriptors WHERE device_id=$1`, device); err != nil {
		t.Fatal(err)
	}
}

// A multi-relation class reports every relation it deleted, so a full page can
// report more rows than the batch size. The drain loop must still treat that as
// a full page and keep going until the class is empty.
func TestRetentionClassesTaskDrainsMultiRelationPagesReportingMoreThanBatch(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	policyService := retention.NewRuntimePolicyService(pool, nil)
	if err := policyService.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	policy := retention.ProtocolRuntimePolicy()
	policy.MaintenanceBatchSize = 2
	policy.Revision = 2
	setRuntimePolicyForMaintenanceTest(ctx, t, harness, policy)
	const operations = 5
	for i := 0; i < operations; i++ {
		creatorID, operationID, endpointID, keyID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()-interval '4000 days') RETURNING id)
				INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{creatorID}},
			{`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, $3, 'test', 'active', $2, clock_timestamp()-interval '4000 days', 'macos', '/opt/homebrew')`, []any{endpointID, creatorID, "fixture-" + endpointID.String()}},
			{`INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, '\\x01'::bytea, 'active', clock_timestamp()-interval '4000 days')`, []any{keyID, endpointID}},
			{`INSERT INTO operations (id, creator_kind, creator_user_id, command_kind, package_kind, package_identity, target_snapshot_digest, target_snapshot_json, request_digest, request_json, protocol_version, created_at, expires_at) VALUES ($1, 'console-user', $2, 'homebrew-install', 'formula', 'homebrew/core/retention', '\\x01'::bytea, '\\x01'::bytea, $3, '\\x01'::bytea, 1, clock_timestamp()-interval '4000 days', clock_timestamp()-interval '3999 days')`, []any{operationID, creatorID, operationID[:]}},
			{`INSERT INTO operation_targets (operation_id, endpoint_id, active_key_id, active_key_fingerprint, authority_version, policy_effective_revision, policy_envelope_digest, state, next_eligible_at, current_delivery_attempt_id, created_at, terminal_at, terminal_disposition) VALUES ($1, $2, $3, '\\x01'::bytea, 1, 1, '\\x01'::bytea, 'succeeded', clock_timestamp()-interval '4000 days', NULL, clock_timestamp()-interval '4000 days', clock_timestamp()-interval '4000 days', 'succeeded')`, []any{operationID, endpointID, keyID}},
		} {
			if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
				t.Fatalf("seed expired operation: %v", err)
			}
		}
	}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: retention.NewService(pool, maintenanceRetentionAppender{}), PolicySource: policyService}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 2}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("RunOnce() = %v, %v", ran, err)
	}
	var left, affected int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM operations), coalesce((SELECT sum(affected_count) FROM retention_maintenance_receipts WHERE retention_class=$1),0)`, retention.Operations).Scan(&left, &affected); err != nil {
		t.Fatal(err)
	}
	// Every operation deletes its target and itself, so the full pages of two
	// operations each report four rows against a batch size of two.
	if left != 0 || affected != operations*2 {
		t.Fatalf("operations left=%d affected=%d, want 0 and %d", left, affected, operations*2)
	}
}

func TestRetentionClassesTaskCapsFullPages(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	policyService := retention.NewRuntimePolicyService(pool, nil)
	if err := policyService.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	policy := retention.ProtocolRuntimePolicy()
	policy.MaintenanceBatchSize = 2
	policy.Revision = 2
	setRuntimePolicyForMaintenanceTest(ctx, t, harness, policy)
	seedExpiredRetentionBacklog(t, harness, 102)
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: retention.NewService(pool, maintenanceRetentionAppender{}), PolicySource: policyService}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 2}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("RunOnce() = %v, %v", ran, err)
	}
	var parent uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT run_id FROM maintenance_domain_runs WHERE domain='retention'`).Scan(&parent); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		var left, receipts, affected int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_payloads), count(*), coalesce(sum(affected_count),0) FROM retention_maintenance_receipts WHERE retention_class=$1`, retention.RawInventoryEvidence).Scan(&left, &receipts, &affected); err != nil {
			t.Fatal(err)
		}
		if left != 2 || receipts != 50 || affected != 100 {
			t.Fatalf("left=%d receipts=%d affected=%d; want 2, 50, 100", left, receipts, affected)
		}
	}
	check()
	if err := task.Run(ctx, parent.String(), 2); err != nil {
		t.Fatal(err)
	}
	check()
}

// cancellationRetentionRunner cancels after a real page has committed, before
// control returns to the adapter. No timing or scheduler sleeps are involved.
type cancellationRetentionRunner struct {
	*retention.Service
	cancel context.CancelFunc
	calls  int
}

func (runner *cancellationRetentionRunner) Run(ctx context.Context, input retention.RunInput) (retention.Result, error) {
	runner.calls++
	result, err := runner.Service.Run(ctx, input)
	if runner.calls == 1 && err == nil {
		runner.cancel()
	}
	return result, err
}

type cancellationRetentionTask struct {
	RetentionClassesTask
	runner *cancellationRetentionRunner
}

func (task cancellationRetentionTask) Run(ctx context.Context, parent string, batch int) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	task.runner.cancel = cancel
	return task.RetentionClassesTask.Run(ctx, parent, batch)
}

func TestRetentionClassesTaskStopsBetweenPagesOnCancellation(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	policyService := retention.NewRuntimePolicyService(pool, nil)
	if err := policyService.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	policy := retention.ProtocolRuntimePolicy()
	policy.MaintenanceBatchSize = 2
	policy.Revision = 2
	setRuntimePolicyForMaintenanceTest(ctx, t, harness, policy)
	seedExpiredRetentionBacklog(t, harness, 5)
	runner := &cancellationRetentionRunner{Service: retention.NewService(pool, maintenanceRetentionAppender{})}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: runner, PolicySource: policyService}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 2}}, []Task{cancellationRetentionTask{RetentionClassesTask: task, runner: runner}})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); !ran || !errors.Is(err, context.Canceled) {
		t.Fatalf("RunOnce() = %v, %v, want cancellation", ran, err)
	}
	var parent uuid.UUID
	var left, receipts, affected int
	if err := pool.QueryRow(ctx, `SELECT run_id FROM maintenance_domain_runs WHERE domain='retention'`).Scan(&parent); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_payloads), count(*), coalesce(sum(affected_count),0) FROM retention_maintenance_receipts WHERE retention_class=$1`, retention.RawInventoryEvidence).Scan(&left, &receipts, &affected); err != nil {
		t.Fatal(err)
	}
	if runner.calls != 1 || left != 3 || receipts != 1 || affected != 2 {
		t.Fatalf("calls=%d left=%d receipts=%d affected=%d, want 1, 3, 1, 2", runner.calls, left, receipts, affected)
	}
	// Reclaim the same parent using the real service and its already bound policy.
	task.Service = runner.Service
	if err := task.Run(ctx, parent.String(), 2); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_payloads), count(*), coalesce(sum(affected_count),0) FROM retention_maintenance_receipts WHERE retention_class=$1`, retention.RawInventoryEvidence).Scan(&left, &receipts, &affected); err != nil {
		t.Fatal(err)
	}
	if left != 0 || receipts != 3 || affected != 5 {
		t.Fatalf("resumed left=%d receipts=%d affected=%d, want 0, 3, 5", left, receipts, affected)
	}
}

func TestConfiguredRetentionDrainsMultiplePages(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	runtime := retention.NewRuntimePolicyService(pool, nil)
	if err := runtime.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	configured := retentionpolicy.NewService(pool)
	batch := mustMaintenanceInt(t, limits.RetentionMaintenanceV1RetentionDeletionBatchSize)
	seedExpiredRetentionBacklog(t, harness, batch+1)
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: retention.NewService(pool, maintenanceRetentionAppender{}), PolicySource: runtime, ConfiguredPolicy: configured}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("RunOnce() = %v, %v", ran, err)
	}
	var parent uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT run_id FROM maintenance_domain_runs WHERE domain='retention'`).Scan(&parent); err != nil {
		t.Fatal(err)
	}
	var remaining, total int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_payloads), count(*) FROM retention_maintenance_receipts WHERE retention_class=$1`, retention.RawInventoryEvidence).Scan(&remaining, &total); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 || total != 2 {
		t.Fatalf("remaining=%d receipts=%d, want 0 and 2", remaining, total)
	}
	for i, want := range []int{batch, 1} {
		name := string(retention.RawInventoryEvidence)
		if i > 0 {
			name += "#2"
		}
		var count int
		if err := pool.QueryRow(ctx, `SELECT affected_count FROM retention_maintenance_receipts WHERE run_id=$1`, uuid.NewSHA1(parent, []byte(name))).Scan(&count); err != nil || count != want {
			t.Fatalf("page %d affected=%d error=%v, want %d", i+1, count, err, want)
		}
	}
}

func TestRetentionClassesTaskPrunesFromConfiguredPolicyRunSnapshot(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()

	configured := retentionpolicy.NewService(harness.ApplicationPool())
	owner := seedRetentionPolicyOwner(ctx, t, harness)
	current, err := configured.Current(ctx)
	if err != nil {
		t.Fatalf("Current() error = %v", err)
	}
	request, err := retentionpolicy.NewUpdateRequest(
		owner.UserID, owner.ID, current.Revision, "configured-pruning-snapshot",
		"Retain command and audit evidence for the approved window", true,
		map[retentionpolicy.Class]*uint64{
			retentionpolicy.CommandOutput: daysForConfiguredRetentionTest(45),
			retentionpolicy.AuditEvents:   daysForConfiguredRetentionTest(730),
		},
	)
	if err != nil {
		t.Fatalf("NewUpdateRequest() error = %v", err)
	}
	updated, err := configured.Update(ctx, request)
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	afterClaim, err := retentionpolicy.NewUpdateRequest(
		owner.UserID, owner.ID, updated.Revision, "configured-pruning-next-revision",
		"Retain command and audit evidence for the next approved window", false,
		map[retentionpolicy.Class]*uint64{
			retentionpolicy.CommandOutput: daysForConfiguredRetentionTest(60),
			retentionpolicy.AuditEvents:   daysForConfiguredRetentionTest(731),
		},
	)
	if err != nil {
		t.Fatalf("NewUpdateRequest(next revision) error = %v", err)
	}

	runtimePolicy := retention.NewRuntimePolicyService(harness.ApplicationPool(), nil)
	if err := runtimePolicy.Ensure(ctx); err != nil {
		t.Fatalf("Ensure runtime policy: %v", err)
	}
	runner := &databaseTimedRetentionRunner{
		Service: retention.NewService(harness.ApplicationPool(), maintenanceRetentionAppender{}),
		harness: harness,
		clocks:  make(map[retention.Class]retentionDatabaseClockInterval),
	}
	task := RetentionClassesTask{
		TaskDomain:   DomainRetention,
		Service:      runner,
		PolicySource: runtimePolicy,
		ConfiguredPolicy: &updatingConfiguredRetentionPolicy{
			delegate: configured,
			afterBind: func() error {
				_, err := configured.Update(ctx, afterClaim)
				return err
			},
		},
	}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler() error = %v", err)
	}
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("RunOnce() ran=%t error=%v", ran, err)
	}
	if current, err := configured.Current(ctx); err != nil || current.Revision != updated.Revision+1 {
		t.Fatalf("post-claim policy = %#v, %v; want revision %d", current, err, updated.Revision+1)
	}

	type receipt struct {
		revision int64
		cutoff   time.Time
	}
	receipts := map[retention.Class]receipt{}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT retention_class, policy_authority_revision, cutoff_at FROM retention_maintenance_receipts`)
	if err != nil {
		t.Fatalf("read pruning receipts: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var class retention.Class
		var value receipt
		if err := rows.Scan(&class, &value.revision, &value.cutoff); err != nil {
			t.Fatalf("scan pruning receipt: %v", err)
		}
		receipts[class] = value
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate pruning receipts: %v", err)
	}
	for class, days := range map[retention.Class]int{
		retention.CommandOutput: 45,
		retention.AuditEvents:   730,
	} {
		receipt, ok := receipts[class]
		if !ok {
			t.Fatalf("missing configured pruning receipt for %q", class)
		}
		if receipt.revision <= 0 || uint64(receipt.revision) != updated.Revision {
			t.Fatalf("%q receipt revision = %d, want configured revision %d", class, receipt.revision, updated.Revision)
		}
		runner.assertCutoff(t, class, receipt.cutoff, time.Duration(days)*24*time.Hour)
	}
	if _, exists := receipts[retention.NormalizedInventoryHistory]; exists {
		t.Fatal("unbounded normalized inventory history received a pruning receipt")
	}
}

func TestInterruptedConfiguredRetentionReclaimsOriginalBoundPolicy(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	configured := retentionpolicy.NewService(harness.ApplicationPool())
	owner := seedRetentionPolicyOwner(ctx, t, harness)
	initial, err := configured.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	change := func(expected uint64, key string, days uint64) retentionpolicy.Policy {
		t.Helper()
		request, err := retentionpolicy.NewUpdateRequest(owner.UserID, owner.ID, expected, key,
			"Change command retention for interrupted claim regression", false,
			map[retentionpolicy.Class]*uint64{retentionpolicy.CommandOutput: &days})
		if err != nil {
			t.Fatal(err)
		}
		policy, err := configured.Update(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	bound := change(initial.Revision, "interrupted-retention-old", 45)
	runtimePolicy := retention.NewRuntimePolicyService(harness.ApplicationPool(), nil)
	if err := runtimePolicy.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	timedRunner := &databaseTimedRetentionRunner{
		Service: retention.NewService(harness.ApplicationPool(), maintenanceRetentionAppender{}),
		harness: harness,
		clocks:  make(map[retention.Class]retentionDatabaseClockInterval),
	}
	runner := &interruptAfterFirstRetentionChild{delegate: timedRunner}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: runner, PolicySource: runtimePolicy, ConfiguredPolicy: configured}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); !ran || !errors.Is(err, errInterruptedRetentionRun) {
		t.Fatalf("first RunOnce() ran=%t error=%v", ran, err)
	}
	var parent uuid.UUID
	var originalPolicy []byte
	var boundAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT run_id, policy, bound_at FROM retention_policy_run_snapshots`).Scan(&parent, &originalPolicy, &boundAt); err != nil {
		t.Fatal(err)
	}
	firstChild := uuid.NewSHA1(parent, []byte(retention.RawInventoryEvidence))
	var firstCutoff, firstCompleted time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT cutoff_at, completed_at FROM retention_maintenance_receipts WHERE run_id=$1`, firstChild).Scan(&firstCutoff, &firstCompleted); err != nil {
		t.Fatalf("first child committed before interruption: %v", err)
	}
	newer := change(bound.Revision, "interrupted-retention-new", 60)
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("reclaim RunOnce() ran=%t error=%v", ran, err)
	}
	var completedParent uuid.UUID
	var completedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT run_id, completed_at FROM maintenance_domain_runs WHERE domain='retention'`).Scan(&completedParent, &completedAt); err != nil || completedParent != parent || completedAt.IsZero() {
		t.Fatalf("parent after retry id=%s completed=%s error=%v, want original %s completed", completedParent, completedAt, err, parent)
	}
	var savedPolicy []byte
	var savedAt time.Time
	var savedRevision int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT revision, policy, bound_at FROM retention_policy_run_snapshots WHERE run_id=$1`, parent).Scan(&savedRevision, &savedPolicy, &savedAt); err != nil {
		t.Fatal(err)
	}
	if savedRevision <= 0 || uint64(savedRevision) != bound.Revision || string(savedPolicy) != string(originalPolicy) || !savedAt.Equal(boundAt) {
		t.Fatalf("immutable bound snapshot changed: revision=%d, policyEqual=%t, boundAtEqual=%t", savedRevision, string(savedPolicy) == string(originalPolicy), savedAt.Equal(boundAt))
	}
	var receiptCount, firstCount int
	var persistedCutoff, persistedCompleted, commandCutoff time.Time
	var commandRevision int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE run_id=$1) FROM retention_maintenance_receipts`, firstChild).Scan(&receiptCount, &firstCount); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT cutoff_at, completed_at FROM retention_maintenance_receipts WHERE run_id=$1`, firstChild).Scan(&persistedCutoff, &persistedCompleted); err != nil {
		t.Fatal(err)
	}
	commandChild := uuid.NewSHA1(parent, []byte(retention.CommandOutput))
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT cutoff_at, policy_authority_revision FROM retention_maintenance_receipts WHERE run_id=$1`, commandChild).Scan(&commandCutoff, &commandRevision); err != nil {
		t.Fatal(err)
	}
	if receiptCount != 8 || firstCount != 1 || !persistedCutoff.Equal(firstCutoff) || !persistedCompleted.Equal(firstCompleted) {
		t.Fatalf("child receipts count=%d firstCount=%d first receipt changed=%t", receiptCount, firstCount, !persistedCutoff.Equal(firstCutoff) || !persistedCompleted.Equal(firstCompleted))
	}
	if commandRevision <= 0 || uint64(commandRevision) != bound.Revision || uint64(commandRevision) == newer.Revision {
		t.Fatalf("command receipt revision=%d, want original %d not newer %d", commandRevision, bound.Revision, newer.Revision)
	}
	timedRunner.assertCutoff(t, retention.CommandOutput, commandCutoff, 45*24*time.Hour)
}

// The service derives each new cutoff from PostgreSQL time after taking its
// class lock, not from host time at the start of the scheduler execution.
// Bracket each real child execution with readings from that same database.
// Scheduler work and earlier children therefore impose no latency assumption.
type retentionDatabaseClockInterval struct {
	before time.Time
	after  time.Time
}

type databaseTimedRetentionRunner struct {
	*retention.Service
	harness *testdb.Harness
	clocks  map[retention.Class]retentionDatabaseClockInterval
}

func (runner *databaseTimedRetentionRunner) Run(ctx context.Context, input retention.RunInput) (retention.Result, error) {
	var interval retentionDatabaseClockInterval
	if err := runner.harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&interval.before); err != nil {
		return retention.Result{}, err
	}
	result, err := runner.Service.Run(ctx, input)
	if err != nil {
		return result, err
	}
	if err := runner.harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&interval.after); err != nil {
		return retention.Result{}, err
	}
	runner.clocks[input.Class] = interval
	return result, nil
}

func (runner *databaseTimedRetentionRunner) assertCutoff(t *testing.T, class retention.Class, cutoff time.Time, window time.Duration) {
	t.Helper()
	interval, ok := runner.clocks[class]
	if !ok {
		t.Fatalf("missing database clock interval for %q", class)
	}
	derivedAt := cutoff.Add(window)
	if derivedAt.Before(interval.before) || derivedAt.After(interval.after) {
		t.Fatalf("%q cutoff=%s plus configured window %s = %s, want database time in [%s, %s]", class, cutoff, window, derivedAt, interval.before, interval.after)
	}
}

type interruptAfterFirstRetentionChild struct {
	delegate *databaseTimedRetentionRunner
	calls    int
}

func (runner *interruptAfterFirstRetentionChild) Run(ctx context.Context, input retention.RunInput) (retention.Result, error) {
	runner.calls++
	if runner.calls == 2 {
		return retention.Result{}, errInterruptedRetentionRun
	}
	return runner.delegate.Run(ctx, input)
}

func (runner *interruptAfterFirstRetentionChild) BindMaintenanceRun(ctx context.Context, tx pgx.Tx, runID string) error {
	return runner.delegate.BindMaintenanceRun(ctx, tx, runID)
}

func (runner *interruptAfterFirstRetentionChild) MaintenanceRunPolicy(ctx context.Context, runID string) (retention.RuntimePolicy, retention.PolicyAuthority, error) {
	return runner.delegate.MaintenanceRunPolicy(ctx, runID)
}

func TestRetentionClassesTaskReadsOneDynamicPolicySnapshotPerExecution(t *testing.T) {
	source := newAtomicRuntimePolicySource(retention.ProtocolRuntimePolicy())
	runner := &capturingRetentionRunner{source: source, bound: make(map[string]retention.RuntimePolicy)}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: runner, PolicySource: source}

	if err := task.Run(context.Background(), uuid.NewString(), 1); err != nil {
		t.Fatalf("first Run() error = %v", err)
	}
	if source.reads.Load() != 1 {
		t.Fatalf("first Run() policy reads = %d, want 1", source.reads.Load())
	}
	first := runner.take()
	assertRetentionRuns(t, first, []retentionRunCapture{
		{class: retention.RawInventoryEvidence, window: mustRetentionWindow(t, limits.RetentionMaintenanceV1RawEvidenceRetentionDays), batch: mustMaintenanceInt(t, limits.RetentionMaintenanceV1RetentionDeletionBatchSize)},
		{class: retention.CommandOutput, window: mustEmailRetentionWindow(t, email.EmailV1DeliveryOutputRetentionSeconds), batch: mustMaintenanceInt(t, limits.RetentionMaintenanceV1RetentionDeletionBatchSize)},
		{class: retention.OperationDeliveryAttempts, window: mustEmailRetentionWindow(t, email.EmailV1DeliveryAttemptRetentionSeconds), batch: mustMaintenanceInt(t, limits.RetentionMaintenanceV1RetentionDeletionBatchSize)},
		{class: retention.Operations, window: mustEmailRetentionWindow(t, email.EmailV1OperationRetentionSeconds), batch: mustMaintenanceInt(t, limits.RetentionMaintenanceV1RetentionDeletionBatchSize)},
		{class: retention.AuditEvents, window: mustEmailRetentionWindow(t, email.EmailV1AuditRetentionSeconds), batch: mustMaintenanceInt(t, limits.RetentionMaintenanceV1RetentionDeletionBatchSize)},
		{class: retention.EndpointLogDiagnostic, window: mustEmailRetentionWindow(t, endpointlogs.EndpointLogStreamV1DiagnosticRetentionSeconds), batch: mustMaintenanceInt(t, limits.RetentionMaintenanceV1RetentionDeletionBatchSize)},
		{class: retention.EndpointLogAudit, window: mustEmailRetentionWindow(t, endpointlogs.EndpointLogStreamV1AuditRetentionSeconds), batch: mustMaintenanceInt(t, limits.RetentionMaintenanceV1RetentionDeletionBatchSize)},
	})

	next := retention.RuntimePolicy{
		RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays,
		HistoryRetentionDays:      limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
		MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds,
		MaintenanceBatchSize:      limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum,
		Revision:                  2,
	}
	source.Store(next)
	if err := task.Run(context.Background(), uuid.NewString(), 1); err != nil {
		t.Fatalf("second Run() error = %v", err)
	}
	if source.reads.Load() != 2 {
		t.Fatalf("two Run() policy reads = %d, want 2", source.reads.Load())
	}
	second := runner.take()
	assertRetentionRuns(t, second, []retentionRunCapture{
		{class: retention.RawInventoryEvidence, window: mustRetentionWindow(t, next.RawEvidenceRetentionDays), batch: mustMaintenanceInt(t, next.MaintenanceBatchSize)},
		{class: retention.NormalizedInventoryHistory, window: mustRetentionWindow(t, next.HistoryRetentionDays), batch: mustMaintenanceInt(t, next.MaintenanceBatchSize)},
		{class: retention.CommandOutput, window: mustEmailRetentionWindow(t, email.EmailV1DeliveryOutputRetentionSeconds), batch: mustMaintenanceInt(t, next.MaintenanceBatchSize)},
		{class: retention.OperationDeliveryAttempts, window: mustEmailRetentionWindow(t, email.EmailV1DeliveryAttemptRetentionSeconds), batch: mustMaintenanceInt(t, next.MaintenanceBatchSize)},
		{class: retention.Operations, window: mustEmailRetentionWindow(t, email.EmailV1OperationRetentionSeconds), batch: mustMaintenanceInt(t, next.MaintenanceBatchSize)},
		{class: retention.AuditEvents, window: mustEmailRetentionWindow(t, email.EmailV1AuditRetentionSeconds), batch: mustMaintenanceInt(t, next.MaintenanceBatchSize)},
		{class: retention.EndpointLogDiagnostic, window: mustEmailRetentionWindow(t, endpointlogs.EndpointLogStreamV1DiagnosticRetentionSeconds), batch: mustMaintenanceInt(t, next.MaintenanceBatchSize)},
		{class: retention.EndpointLogAudit, window: mustEmailRetentionWindow(t, endpointlogs.EndpointLogStreamV1AuditRetentionSeconds), batch: mustMaintenanceInt(t, next.MaintenanceBatchSize)},
	})
}

func TestDynamicRetentionPolicyReadsAreRaceFreeDuringUpdates(t *testing.T) {
	first := retention.ProtocolRuntimePolicy()
	second := retention.RuntimePolicy{
		RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
		HistoryRetentionDays:      limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays,
		MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds,
		MaintenanceBatchSize:      limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum,
		Revision:                  2,
	}
	source := newAtomicRuntimePolicySource(first)
	runner := &capturingRetentionRunner{source: source, bound: make(map[string]retention.RuntimePolicy)}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: runner, PolicySource: source}
	start := make(chan struct{})
	errs := make(chan error, 16)
	var group sync.WaitGroup
	for index := range 16 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			if index%2 == 0 {
				source.Store(first)
			} else {
				source.Store(second)
			}
			errs <- task.Run(context.Background(), uuid.NewString(), 1)
		}()
	}
	close(start)
	group.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Run() error = %v", err)
		}
	}
}

func TestSchedulerPersistsClaimedDynamicRetentionCadenceAfterExecution(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	first := retention.ProtocolRuntimePolicy()
	first.MaintenanceCadenceSeconds = limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds
	second := first
	second.MaintenanceCadenceSeconds = limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds
	second.Revision++
	source := newAtomicRuntimePolicySource(first)
	runner := &capturingRetentionRunner{source: source, bound: make(map[string]retention.RuntimePolicy), afterFirst: func() { source.Store(second) }}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: runner, PolicySource: source}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainRetention, Cadence: mustMaintenanceCadence(t, first.MaintenanceCadenceSeconds), BatchSize: mustMaintenanceInt(t, first.MaintenanceBatchSize)}},
		[]Task{task})
	if err != nil {
		t.Fatalf("NewScheduler() error = %v", err)
	}
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("RunOnce() ran=%t error=%v", ran, err)
	}
	var completedAt, nextDueAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT run.completed_at, cursor.next_due_at
FROM maintenance_domain_runs AS run
JOIN maintenance_domain_cursors AS cursor ON cursor.domain = run.domain
WHERE run.domain = 'retention'`).Scan(&completedAt, &nextDueAt); err != nil {
		t.Fatalf("read dynamic cadence: %v", err)
	}
	if nextDueAt.Sub(completedAt) != mustMaintenanceCadence(t, first.MaintenanceCadenceSeconds) {
		t.Fatalf("next retention cadence = %s, want claimed %s", nextDueAt.Sub(completedAt), mustMaintenanceCadence(t, first.MaintenanceCadenceSeconds))
	}
}

func TestInterruptedRetentionRunReusesClaimedPolicyAcrossConcurrentUpdate(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	policyService := retention.NewRuntimePolicyService(harness.ApplicationPool(), nil)
	if err := policyService.Ensure(ctx); err != nil {
		t.Fatalf("seed runtime policy: %v", err)
	}
	first := retention.RuntimePolicy{
		RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays,
		HistoryRetentionDays:      limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays,
		MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds,
		MaintenanceBatchSize:      limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum,
		Revision:                  2,
	}
	setRuntimePolicyForMaintenanceTest(ctx, t, harness, first)
	second := retention.RuntimePolicy{
		RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
		HistoryRetentionDays:      limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
		MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds,
		MaintenanceBatchSize:      limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum,
		Revision:                  3,
	}
	runner := newInterruptedRetentionRunner(retention.NewService(harness.ApplicationPool(), maintenanceRetentionAppender{}))
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: runner, PolicySource: policyService}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainRetention, Cadence: mustMaintenanceCadence(t, first.MaintenanceCadenceSeconds), BatchSize: mustMaintenanceInt(t, first.MaintenanceBatchSize)}},
		[]Task{task})
	if err != nil {
		t.Fatalf("NewScheduler() error = %v", err)
	}

	firstResult := make(chan error, 1)
	go func() {
		_, runErr := scheduler.RunOnce(ctx)
		firstResult <- runErr
	}()
	<-runner.interrupted
	setRuntimePolicyForMaintenanceTest(ctx, t, harness, second)
	close(runner.resume)
	if runErr := <-firstResult; !errors.Is(runErr, errInterruptedRetentionRun) {
		t.Fatalf("interrupted RunOnce() error = %v", runErr)
	}
	if ran, runErr := scheduler.RunOnce(ctx); runErr != nil || !ran {
		t.Fatalf("retried RunOnce() ran=%t error=%v", ran, runErr)
	}

	runs := runner.policyRuns()
	if len(runs) != 10 {
		t.Fatalf("retention child executions = %d, want 10", len(runs))
	}
	for index, run := range runs {
		if run.revision != first.Revision || run.rawWindow != mustRetentionWindow(t, first.RawEvidenceRetentionDays) || run.historyWindow != mustRetentionWindow(t, first.HistoryRetentionDays) || run.batch != mustMaintenanceInt(t, first.MaintenanceBatchSize) {
			t.Fatalf("retention child execution %d authority = %#v, want revision %d snapshot", index, run, first.Revision)
		}
	}
	var parentRevision int64
	var completedAt, nextDueAt time.Time
	var receipts, receiptAuthorities int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
    run.retention_policy_revision, run.completed_at, cursor.next_due_at,
    (SELECT count(*) FROM retention_maintenance_receipts),
    (SELECT count(DISTINCT policy_authority_fingerprint) FROM retention_maintenance_receipts)
FROM maintenance_domain_runs AS run
JOIN maintenance_domain_cursors AS cursor ON cursor.domain = run.domain
WHERE run.domain = 'retention'`).Scan(&parentRevision, &completedAt, &nextDueAt, &receipts, &receiptAuthorities); err != nil {
		t.Fatalf("read retained parent authority: %v", err)
	}
	if parentRevision != int64(first.Revision) || // #nosec G115 -- protocol test revision is a fixed small positive value.
		receipts != 8 || receiptAuthorities != 1 {
		t.Fatalf("retention parent revision=%d receipts=%d authorities=%d", parentRevision, receipts, receiptAuthorities)
	}
	if nextDueAt.Sub(completedAt) != mustMaintenanceCadence(t, first.MaintenanceCadenceSeconds) {
		t.Fatalf("next retention cadence = %s, want claimed %s", nextDueAt.Sub(completedAt), mustMaintenanceCadence(t, first.MaintenanceCadenceSeconds))
	}
}

func TestRetentionClassesTaskNormalizesDomainStorageFailure(t *testing.T) {
	policy := retention.ProtocolRuntimePolicy()
	runner := &unavailableRetentionRunner{policy: policy}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: runner}

	err := task.Run(context.Background(), uuid.NewString(), 1)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Run() error = %v, want maintenance unavailable", err)
	}
}

func seedRetentionPolicyOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	userID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	return seedRetentionPolicyOwnerSession(ctx, t, harness, userID)
}

func seedRetentionPolicyOwnerSession(ctx context.Context, t *testing.T, harness *testdb.Harness, userID uuid.UUID) auth.Session {
	t.Helper()
	sessionID := uuid.New()
	token, csrf := sha256.Sum256([]byte("retention-token-"+sessionID.String())), sha256.Sum256([]byte("retention-csrf-"+sessionID.String()))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed owner session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func daysForConfiguredRetentionTest(value uint64) *uint64 { return &value }

type updatingConfiguredRetentionPolicy struct {
	delegate  *retentionpolicy.Service
	afterBind func() error
	once      sync.Once
	err       error
}

func (source *updatingConfiguredRetentionPolicy) BindRun(ctx context.Context, tx pgx.Tx, runID string) error {
	if err := source.delegate.BindRun(ctx, tx, runID); err != nil {
		return err
	}
	source.once.Do(func() { source.err = source.afterBind() })
	return source.err
}

func (source *updatingConfiguredRetentionPolicy) RunPolicy(ctx context.Context, runID string) (retentionpolicy.Policy, error) {
	return source.delegate.RunPolicy(ctx, runID)
}

var errInterruptedRetentionRun = errors.New("retention run interrupted")

type maintenanceRetentionAppender struct{}

func (maintenanceRetentionAppender) AppendRetentionMaintenance(context.Context, pgx.Tx, retention.AuditRecord) error {
	return nil
}

type unavailableRetentionRunner struct{ policy retention.RuntimePolicy }

func (runner *unavailableRetentionRunner) Run(context.Context, retention.RunInput) (retention.Result, error) {
	return retention.Result{}, retention.ErrUnavailable
}

func (runner *unavailableRetentionRunner) BindMaintenanceRun(context.Context, pgx.Tx, string) error {
	return nil
}

func (runner *unavailableRetentionRunner) MaintenanceRunPolicy(context.Context, string) (retention.RuntimePolicy, retention.PolicyAuthority, error) {
	return runner.policy, retention.PolicyAuthority{}, nil
}

type capturedRuntimePolicy struct {
	revision      uint64
	rawWindow     time.Duration
	historyWindow time.Duration
	batch         int
}

type interruptedRetentionRunner struct {
	delegate    *retention.Service
	interrupted chan struct{}
	resume      chan struct{}
	mu          sync.Mutex
	calls       int
	runs        []capturedRuntimePolicy
}

func newInterruptedRetentionRunner(delegate *retention.Service) *interruptedRetentionRunner {
	return &interruptedRetentionRunner{delegate: delegate, interrupted: make(chan struct{}), resume: make(chan struct{})}
}

func (runner *interruptedRetentionRunner) Run(ctx context.Context, input retention.RunInput) (retention.Result, error) {
	rawWindow, _ := input.Policy.Window(retention.RawInventoryEvidence)
	historyWindow, _ := input.Policy.Window(retention.NormalizedInventoryHistory)
	batch, _ := input.Policy.BatchSize(input.Class)
	runner.mu.Lock()
	runner.calls++
	call := runner.calls
	runner.runs = append(runner.runs, capturedRuntimePolicy{revision: input.Authority.Revision(), rawWindow: rawWindow, historyWindow: historyWindow, batch: batch})
	runner.mu.Unlock()
	if call == 2 {
		close(runner.interrupted)
		<-runner.resume
		return retention.Result{}, errInterruptedRetentionRun
	}
	return runner.delegate.Run(ctx, input)
}

func (runner *interruptedRetentionRunner) BindMaintenanceRun(ctx context.Context, tx pgx.Tx, runID string) error {
	return runner.delegate.BindMaintenanceRun(ctx, tx, runID)
}

func (runner *interruptedRetentionRunner) MaintenanceRunPolicy(ctx context.Context, runID string) (retention.RuntimePolicy, retention.PolicyAuthority, error) {
	return runner.delegate.MaintenanceRunPolicy(ctx, runID)
}

func (runner *interruptedRetentionRunner) policyRuns() []capturedRuntimePolicy {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return append([]capturedRuntimePolicy(nil), runner.runs...)
}

func setRuntimePolicyForMaintenanceTest(ctx context.Context, t *testing.T, harness *testdb.Harness, policy retention.RuntimePolicy) {
	t.Helper()
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE retention_runtime_policy
SET raw_evidence_retention_days = $1, history_retention_days = $2,
    maintenance_cadence_seconds = $3, maintenance_batch_size = $4,
    revision = $5, updated_at = clock_timestamp()
WHERE singleton`, policy.RawEvidenceRetentionDays, policy.HistoryRetentionDays,
		policy.MaintenanceCadenceSeconds, policy.MaintenanceBatchSize, policy.Revision); err != nil {
		t.Fatalf("set runtime policy revision %d: %v", policy.Revision, err)
	}
}

type atomicRuntimePolicySource struct {
	value atomic.Pointer[retention.RuntimePolicy]
	reads atomic.Uint64
}

func newAtomicRuntimePolicySource(policy retention.RuntimePolicy) *atomicRuntimePolicySource {
	source := &atomicRuntimePolicySource{}
	source.Store(policy)
	return source
}

func (source *atomicRuntimePolicySource) Store(policy retention.RuntimePolicy) {
	policyCopy := policy
	source.value.Store(&policyCopy)
}

func (source *atomicRuntimePolicySource) Current(context.Context) (retention.RuntimePolicy, error) {
	source.reads.Add(1)
	return *source.value.Load(), nil
}

type retentionRunCapture struct {
	class  retention.Class
	window time.Duration
	batch  int
}

func assertRetentionRuns(t *testing.T, got, want []retentionRunCapture) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("retention runs=%#v, want %#v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("retention run %d=%#v, want %#v", index, got[index], want[index])
		}
	}
}

type capturingRetentionRunner struct {
	mu         sync.Mutex
	runs       []retentionRunCapture
	source     retention.RuntimePolicySource
	bound      map[string]retention.RuntimePolicy
	afterFirst func()
	once       sync.Once
}

func (runner *capturingRetentionRunner) BindMaintenanceRun(ctx context.Context, _ pgx.Tx, runID string) error {
	if runner.source == nil {
		return ErrUnavailable
	}
	policy, err := runner.source.Current(ctx)
	if err != nil {
		return err
	}
	runner.mu.Lock()
	if runner.bound == nil {
		runner.bound = make(map[string]retention.RuntimePolicy)
	}
	if _, exists := runner.bound[runID]; !exists {
		runner.bound[runID] = policy
	}
	runner.mu.Unlock()
	return nil
}

func (runner *capturingRetentionRunner) MaintenanceRunPolicy(ctx context.Context, runID string) (retention.RuntimePolicy, retention.PolicyAuthority, error) {
	runner.mu.Lock()
	policy, exists := runner.bound[runID]
	runner.mu.Unlock()
	if exists {
		return policy, retention.PolicyAuthority{}, nil
	}
	if runner.source == nil {
		return retention.RuntimePolicy{}, retention.PolicyAuthority{}, ErrUnavailable
	}
	policy, err := runner.source.Current(ctx)
	return policy, retention.PolicyAuthority{}, err
}

func (runner *capturingRetentionRunner) Run(_ context.Context, input retention.RunInput) (retention.Result, error) {
	window, windowOK := input.Policy.Window(input.Class)
	batch, batchOK := input.Policy.BatchSize(input.Class)
	if !windowOK || !batchOK {
		return retention.Result{}, ErrUnavailable
	}
	runner.mu.Lock()
	runner.runs = append(runner.runs, retentionRunCapture{class: input.Class, window: window, batch: batch})
	runner.mu.Unlock()
	runner.once.Do(func() {
		if runner.afterFirst != nil {
			runner.afterFirst()
		}
	})
	return retention.Result{}, nil
}

func (runner *capturingRetentionRunner) take() []retentionRunCapture {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runs := append([]retentionRunCapture(nil), runner.runs...)
	runner.runs = nil
	return runs
}

func mustRetentionWindow(t *testing.T, days uint64) time.Duration {
	t.Helper()
	window, ok := retentionDuration(days)
	if !ok {
		t.Fatalf("invalid test retention window %d", days)
	}
	return window
}

func mustEmailRetentionWindow(t *testing.T, seconds uint64) time.Duration {
	t.Helper()
	window, ok := maintenanceDuration(seconds)
	if !ok {
		t.Fatalf("invalid generated email retention window")
	}
	return window
}

func mustMaintenanceCadence(t *testing.T, seconds uint64) time.Duration {
	t.Helper()
	cadence, ok := maintenanceCadence(seconds)
	if !ok {
		t.Fatalf("invalid test maintenance cadence %d", seconds)
	}
	return cadence
}

func mustMaintenanceInt(t *testing.T, value uint64) int {
	t.Helper()
	converted, ok := maintenanceInt(value)
	if !ok {
		t.Fatalf("invalid test maintenance integer %d", value)
	}
	return converted
}
