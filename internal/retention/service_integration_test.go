package retention

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
)

func TestRunDeletesExpiredPayloadsWithoutMutatingInventoryEvidenceOrState(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	expired, fresh := seedRetentionInventory(ctx, t, harness)
	appender := &recordingAppender{}
	service := NewService(harness.ApplicationPool(), appender)

	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: RawInventoryEvidence, Policy: testPolicy{
		window: time.Hour, batch: 10,
	}})
	if err != nil || result.AffectedCount() != 1 || result.Class() != RawInventoryEvidence || result.CutoffAt().IsZero() || result.CompletedAt().IsZero() {
		t.Fatalf("Run() = %#v, %v", result, err)
	}
	if len(appender.records) != 1 || appender.records[0].AffectedCount != 1 || appender.records[0].RunID != result.RunID() {
		t.Fatalf("retention audit = %#v", appender.records)
	}

	var expiredPayloads, freshPayloads, descriptors, observations, heads, current, history, audits, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM homebrew_inventory_evidence_payloads WHERE evidence_digest = $1),
			(SELECT count(*) FROM homebrew_inventory_evidence_payloads WHERE evidence_digest = $2),
			(SELECT count(*) FROM homebrew_inventory_evidence_descriptors),
			(SELECT count(*) FROM homebrew_inventory_observations),
			(SELECT count(*) FROM device_homebrew_inventory_heads),
			(SELECT count(*) FROM device_homebrew_inventory_current_packages),
			(SELECT count(*) FROM device_homebrew_inventory_package_changes),
			(SELECT count(*) FROM audit_events),
			(SELECT count(*) FROM retention_maintenance_receipts WHERE run_id = $3)
	`, expired, fresh, result.RunID()).Scan(&expiredPayloads, &freshPayloads, &descriptors, &observations, &heads, &current, &history, &audits, &receipts); err != nil {
		t.Fatalf("read retention effects: %v", err)
	}
	if expiredPayloads != 0 || freshPayloads != 1 || descriptors != 2 || observations != 2 || heads != 1 || current != 1 || history != 1 || audits != 1 || receipts != 1 {
		t.Fatalf("retention split payloads expired/fresh=%d/%d descriptors=%d observations=%d heads=%d current=%d history=%d audits=%d receipts=%d", expiredPayloads, freshPayloads, descriptors, observations, heads, current, history, audits, receipts)
	}
}

func TestRunOmitsNoOpAuditAndRecordsPruningAudit(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	appender := &recordingAppender{}
	service := NewService(harness.ApplicationPool(), appender)

	noOpRunID := uuid.NewString()
	noOp, err := service.Run(ctx, RunInput{
		RunID: noOpRunID, Class: RawInventoryEvidence,
		Policy: testPolicy{window: time.Hour, batch: 10},
	})
	if err != nil || noOp.AffectedCount() != 0 {
		t.Fatalf("no-op Run() = %#v, %v; want successful zero-count sweep", noOp, err)
	}
	if len(appender.records) != 0 {
		t.Fatalf("no-op retention audit records = %#v, want none", appender.records)
	}
	var noOpReceipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*) FROM retention_maintenance_receipts WHERE run_id = $1
	`, noOpRunID).Scan(&noOpReceipts); err != nil {
		t.Fatalf("read no-op retention receipt: %v", err)
	}
	if noOpReceipts != 1 {
		t.Fatalf("no-op retention receipts = %d, want one durable liveness receipt", noOpReceipts)
	}

	seedExpiredRetentionPayload(ctx, t, harness, "03")
	pruned, err := service.Run(ctx, RunInput{
		RunID: uuid.NewString(), Class: RawInventoryEvidence,
		Policy: testPolicy{window: time.Hour, batch: 10},
	})
	if err != nil || pruned.AffectedCount() != 1 {
		t.Fatalf("pruning Run() = %#v, %v; want one deleted row", pruned, err)
	}
	if len(appender.records) != 1 {
		t.Fatalf("pruning retention audit records = %#v, want one", appender.records)
	}
	if record := appender.records[0]; record.RunID != pruned.RunID() || record.Class != RawInventoryEvidence || record.AffectedCount != 1 {
		t.Fatalf("pruning retention audit record = %#v, want run=%s class=%s affected=1", record, pruned.RunID(), RawInventoryEvidence)
	}
}

func TestCommandAnalyticsRetentionDeletesExpiredWindow(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	deviceID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at) VALUES ($1, 'analytics retention endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp())`, deviceID); err != nil {
		t.Fatal(err)
	}
	analytics := commandanalytics.NewStore(harness.ApplicationPool())
	if err := analytics.Record(ctx, deviceID.String(), brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-10T10:00:00Z", WindowEndedAt: "2026-08-10T10:05:00Z", Counters: []brewcommandtelemetry.CounterV1{{Subcommand: brewcommandtelemetry.BrewSubcommandV1List, ArgumentShape: brewcommandtelemetry.BrewArgumentShapeV1None, InvocationCount: 1, LastRunAt: "2026-08-10T10:04:00Z"}}}); err != nil {
		t.Fatal(err)
	}
	result, err := NewService(harness.ApplicationPool(), &recordingAppender{}).Run(ctx, RunInput{RunID: uuid.NewString(), Class: CommandAnalytics, Policy: testPolicy{window: 24 * time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 1 {
		t.Fatalf("Run() = %#v, %v", result, err)
	}
	windows, err := analytics.Windows(ctx, deviceID.String())
	if err != nil || len(windows) != 0 {
		t.Fatalf("expired analytics window remains: %#v, %v", windows, err)
	}
}

func TestRunDeletesExpiredTerminalOperationTargetAndOperation(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	operationID, endpointID := seedTerminalRetentionOperation(ctx, t, harness, true)
	service := NewService(harness.ApplicationPool(), &recordingAppender{})

	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: Operations, Policy: testPolicy{window: time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 2 {
		t.Fatalf("Run() = %#v, %v", result, err)
	}
	var operations, targets int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM operations WHERE id = $1),
			(SELECT count(*) FROM operation_targets WHERE operation_id = $1 AND endpoint_id = $2)
	`, operationID, endpointID).Scan(&operations, &targets); err != nil {
		t.Fatalf("read deleted operation graph: %v", err)
	}
	if operations != 0 || targets != 0 {
		t.Fatalf("expired terminal graph operations=%d targets=%d, want physical absence", operations, targets)
	}
}

func TestOperationRetentionDeletesGroupTargetingProvenanceWithItsOperation(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	operationID, endpointID := seedTerminalRetentionOperation(ctx, t, harness, true)
	seedOperationGroupProvenance(ctx, t, harness, operationID, endpointID)
	service := NewService(harness.ApplicationPool(), &recordingAppender{})

	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: Operations, Policy: testPolicy{window: time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 2 {
		t.Fatalf("Run() = %#v, %v", result, err)
	}
	var operations, provenance int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM operations WHERE id = $1),
			(SELECT count(*) FROM operation_device_group_provenance WHERE operation_id = $1)
	`, operationID).Scan(&operations, &provenance); err != nil {
		t.Fatalf("read retained group provenance: %v", err)
	}
	if operations != 0 || provenance != 0 {
		t.Fatalf("expired group-targeted operation graph operations=%d provenance=%d, want physical absence", operations, provenance)
	}
}

func TestOperationRetentionPreservesFreshTerminalAndInFlightOperations(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	freshOperationID, _ := seedTerminalRetentionOperation(ctx, t, harness, false)
	inFlightOperationID, inFlightEndpointID := seedTerminalRetentionOperation(ctx, t, harness, false)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE operation_targets
		SET state = 'queued', terminal_at = NULL, terminal_disposition = NULL
		WHERE operation_id = $1 AND endpoint_id = $2
	`, inFlightOperationID, inFlightEndpointID); err != nil {
		t.Fatalf("make operation in flight: %v", err)
	}
	service := NewService(harness.ApplicationPool(), &recordingAppender{})

	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: Operations, Policy: testPolicy{window: time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 0 {
		t.Fatalf("Run() = %#v, %v", result, err)
	}
	var freshOperations, inFlightOperations int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM operations WHERE id = $1),
			(SELECT count(*) FROM operations WHERE id = $2)
	`, freshOperationID, inFlightOperationID).Scan(&freshOperations, &inFlightOperations); err != nil {
		t.Fatalf("read retained operations: %v", err)
	}
	if freshOperations != 1 || inFlightOperations != 1 {
		t.Fatalf("retained operations fresh=%d in-flight=%d", freshOperations, inFlightOperations)
	}
}

func TestOperationRetentionBoundsCandidatesAndReusesItsReceipt(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	firstOperationID, _ := seedTerminalRetentionOperation(ctx, t, harness, true)
	secondOperationID, _ := seedTerminalRetentionOperation(ctx, t, harness, true)
	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	runID := uuid.NewString()

	first, err := service.Run(ctx, RunInput{RunID: runID, Class: Operations, Policy: testPolicy{window: time.Hour, batch: 1}})
	if err != nil || first.AffectedCount() != 2 {
		t.Fatalf("first Run() = %#v, %v", first, err)
	}
	retry, err := service.Run(ctx, RunInput{RunID: runID, Class: Operations, Policy: testPolicy{window: time.Hour, batch: 1}})
	if err != nil || retry != first {
		t.Fatalf("retry Run() = %#v, %v; want %#v", retry, err, first)
	}
	var remainingAfterFirst int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operations WHERE id = $1 OR id = $2`, firstOperationID, secondOperationID).Scan(&remainingAfterFirst); err != nil {
		t.Fatalf("read bounded operation batch: %v", err)
	}
	if remainingAfterFirst != 1 {
		t.Fatalf("operations after bounded batch = %d, want one", remainingAfterFirst)
	}
	second, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: Operations, Policy: testPolicy{window: time.Hour, batch: 1}})
	if err != nil || second.AffectedCount() != 2 {
		t.Fatalf("second Run() = %#v, %v", second, err)
	}
}

func TestOperationRetentionDeletesTerminalEvidenceInForeignKeyOrder(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	operationID, endpointID := seedTerminalRetentionOperation(ctx, t, harness, true)
	seedTerminalRetentionOperationEvidence(ctx, t, harness, operationID, endpointID)
	service := NewService(harness.ApplicationPool(), &recordingAppender{})

	for _, expected := range []struct {
		class Class
		count int64
	}{
		{CommandOutput, 3},
		{OperationDeliveryAttempts, 3},
		{Operations, 4},
	} {
		result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: expected.class, Policy: testPolicy{window: time.Hour, batch: 10}})
		if err != nil || result.AffectedCount() != expected.count {
			t.Fatalf("%s Run() = %#v, %v", expected.class, result, err)
		}
	}
	var operationRows, targetRows, attemptRows, acknowledgementRows, startRows, chunkRows, manifestRows, resultRows, reportRows int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM operations WHERE id = $1),
			(SELECT count(*) FROM operation_targets WHERE operation_id = $1),
			(SELECT count(*) FROM operation_delivery_attempts WHERE operation_id = $1),
			(SELECT count(*) FROM operation_acknowledgements WHERE operation_id = $1),
			(SELECT count(*) FROM operation_starts WHERE operation_id = $1),
			(SELECT count(*) FROM operation_output_chunks WHERE operation_id = $1),
			(SELECT count(*) FROM operation_output_manifests WHERE operation_id = $1),
			(SELECT count(*) FROM operation_result_receipts WHERE operation_id = $1),
			(SELECT count(*) FROM homebrew_containment_reports WHERE device_id = $2 AND execution_id = $1)
	`, operationID, endpointID).Scan(&operationRows, &targetRows, &attemptRows, &acknowledgementRows, &startRows, &chunkRows, &manifestRows, &resultRows, &reportRows); err != nil {
		t.Fatalf("read operation retention absence: %v", err)
	}
	if operationRows != 0 || targetRows != 0 || attemptRows != 0 || acknowledgementRows != 0 || startRows != 0 || chunkRows != 0 || manifestRows != 0 || resultRows != 0 || reportRows != 1 {
		t.Fatalf("operation retention rows operation=%d target=%d attempt=%d acknowledgement=%d start=%d chunk=%d manifest=%d result=%d report=%d", operationRows, targetRows, attemptRows, acknowledgementRows, startRows, chunkRows, manifestRows, resultRows, reportRows)
	}
}

func TestRunRetainsOldPayloadWhenTheSameEvidenceHasAFreshObservation(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	expired, _ := seedRetentionInventory(ctx, t, harness)
	var deviceID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT device_id FROM homebrew_inventory_evidence_descriptors WHERE evidence_digest = $1`, expired).Scan(&deviceID); err != nil {
		t.Fatalf("read evidence device: %v", err)
	}
	insertFreshObservationForEvidence(ctx, t, harness, deviceID, expired)
	service := NewService(harness.ApplicationPool(), &recordingAppender{})

	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: RawInventoryEvidence, Policy: testPolicy{window: time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 0 {
		t.Fatalf("Run() = %#v, %v; fresh observation must retain evidence", result, err)
	}
	var payloads int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM homebrew_inventory_evidence_payloads WHERE (device_id, evidence_digest) = ($1, $2)`, deviceID, expired).Scan(&payloads); err != nil {
		t.Fatalf("read retained payload: %v", err)
	}
	if payloads != 1 {
		t.Fatalf("payload count = %d, want retained child", payloads)
	}
}

func TestTransientRetentionReservesCapacityForSuffixClasses(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	for _, digest := range [][]byte{{1}, {2}, {3}} {
		if _, err := harness.ApplicationPool().Exec(ctx, `
			INSERT INTO device_authority_admission (
				key_digest, key_kind, failures, window_started_at, expires_at
			) VALUES ($1, 'pre-resolution', 1, clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour')
		`, digest); err != nil {
			t.Fatalf("seed expired admission %x: %v", digest, err)
		}
	}
	userID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, userID); err != nil {
		t.Fatalf("seed session user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO sessions (
			id, user_id, scope, token_digest, csrf_digest, fresh_at,
			created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES (
			gen_random_uuid(), $1, 'general', decode(repeat('ab', 32), 'hex'), decode(repeat('cd', 32), 'hex'),
			clock_timestamp() - interval '3 hours', clock_timestamp() - interval '3 hours', clock_timestamp() - interval '3 hours',
			clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour'
		)`, userID); err != nil {
		t.Fatalf("seed expired browser session: %v", err)
	}

	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	first, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: TransientAuthDeviceState, Policy: testPolicy{window: time.Minute, batch: 1}})
	if err != nil || first.AffectedCount() != 1 {
		t.Fatalf("first transient Run() = %#v, %v", first, err)
	}
	var admissions, sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_authority_admission),
			(SELECT count(*) FROM sessions)
	`).Scan(&admissions, &sessions); err != nil {
		t.Fatalf("read fair transient retention effects: %v", err)
	}
	if admissions != 2 || sessions != 1 {
		t.Fatalf("first fair transient retention admissions=%d sessions=%d, want 2/1", admissions, sessions)
	}

	secondService := NewService(harness.ApplicationPool(), &recordingAppender{})
	second, err := secondService.Run(ctx, RunInput{RunID: uuid.NewString(), Class: TransientAuthDeviceState, Policy: testPolicy{window: time.Minute, batch: 1}})
	if err != nil || second.AffectedCount() != 1 {
		t.Fatalf("second transient Run() = %#v, %v", second, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_authority_admission),
			(SELECT count(*) FROM sessions)
	`).Scan(&admissions, &sessions); err != nil {
		t.Fatalf("read second fair transient retention effects: %v", err)
	}
	if admissions != 2 || sessions != 0 {
		t.Fatalf("second fair transient retention admissions=%d sessions=%d, want 2/0", admissions, sessions)
	}
}

func TestRunRechecksRawEvidenceAfterConcurrentInventoryLockHolderCommits(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	expired, _ := seedRetentionInventory(ctx, t, harness)
	var deviceID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT device_id FROM homebrew_inventory_evidence_descriptors WHERE evidence_digest = $1`, expired).Scan(&deviceID); err != nil {
		t.Fatalf("read evidence device: %v", err)
	}
	transaction, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin accepting transaction: %v", err)
	}
	defer func() { _ = transaction.Rollback(ctx) }() // no-op after the explicit commit.
	if _, err := transaction.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id = $1 FOR UPDATE`, deviceID); err != nil {
		t.Fatalf("lock inventory device: %v", err)
	}
	if _, err := transaction.Exec(ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id = $1 FOR UPDATE`, deviceID); err != nil {
		t.Fatalf("lock inventory head: %v", err)
	}
	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	resultCh := make(chan Result, 1)
	errCh := make(chan error, 1)
	go func() {
		result, runErr := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: RawInventoryEvidence, Policy: testPolicy{window: time.Hour, batch: 10}})
		resultCh <- result
		errCh <- runErr
	}()
	insertFreshObservationForEvidenceTx(ctx, t, transaction, deviceID, expired)
	if err := transaction.Commit(ctx); err != nil {
		t.Fatalf("commit accepting transaction: %v", err)
	}
	result := <-resultCh
	if err := <-errCh; err != nil || result.AffectedCount() != 0 {
		t.Fatalf("concurrent Run() = %#v, %v; committed fresh observation must win", result, err)
	}
}

func TestNormalizedHistoryRetentionPreservesInventoryHeadCurrentAndReferencedObservation(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	seedRetentionInventory(ctx, t, harness)
	var protectedDeviceID, protectedObservationID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT device_id, observation_id FROM device_homebrew_inventory_heads`).Scan(&protectedDeviceID, &protectedObservationID); err != nil {
		t.Fatalf("read protected inventory head: %v", err)
	}
	availabilityDigest := []byte{8}
	seedRetentionEvidence(ctx, t, harness, protectedDeviceID, availabilityDigest, true, false)
	var availabilityObservationID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT observation_id FROM homebrew_inventory_observations
		WHERE device_id = $1 AND evidence_digest = $2`, protectedDeviceID, availabilityDigest).Scan(&availabilityObservationID); err != nil {
		t.Fatalf("read availability-referenced observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO catalogue_availability_endpoint_rows (
			device_id, observation_id, package_kind, package_identity, platform, architecture,
			status, collected_at, accepted_at
		) VALUES ($1, $2, 'formula', 'homebrew/core/jq', 'macos', 'arm64', 'no-bottle',
			clock_timestamp() - interval '2 hours', clock_timestamp() - interval '2 hours')`, protectedDeviceID, availabilityObservationID); err != nil {
		t.Fatalf("seed availability-referenced observation: %v", err)
	}

	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: NormalizedInventoryHistory, Policy: testPolicy{window: time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 1 {
		t.Fatalf("normalized-history Run() = %#v, %v", result, err)
	}
	var observations, heads, current, changes, protected, availabilityRows, availabilityProtected int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM homebrew_inventory_observations),
			(SELECT count(*) FROM device_homebrew_inventory_heads),
			(SELECT count(*) FROM device_homebrew_inventory_current_packages),
			(SELECT count(*) FROM device_homebrew_inventory_package_changes),
			(SELECT count(*) FROM homebrew_inventory_observations WHERE (device_id, observation_id) = ($1, $2)),
			(SELECT count(*) FROM catalogue_availability_endpoint_rows WHERE (device_id, observation_id) = ($1, $3)),
			(SELECT count(*) FROM homebrew_inventory_observations WHERE (device_id, observation_id) = ($1, $3))
	`, protectedDeviceID, protectedObservationID, availabilityObservationID).Scan(&observations, &heads, &current, &changes, &protected, &availabilityRows, &availabilityProtected); err != nil {
		t.Fatalf("read normalized retention effects: %v", err)
	}
	if observations != 3 || heads != 1 || current != 1 || changes != 0 || protected != 1 || availabilityRows != 1 || availabilityProtected != 1 {
		t.Fatalf("normalized retention observations=%d heads=%d current=%d changes=%d protected=%d availability-rows=%d availability-protected=%d", observations, heads, current, changes, protected, availabilityRows, availabilityProtected)
	}
}

func TestNormalizedHistoryRetentionReservesCapacityForEligibleObservations(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	expiredDigest, _ := seedRetentionInventory(ctx, t, harness)
	var deviceID, observationID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT descriptor.device_id, observation.observation_id
		FROM homebrew_inventory_evidence_descriptors AS descriptor
		JOIN homebrew_inventory_observations AS observation
		  ON (observation.device_id, observation.evidence_digest) = (descriptor.device_id, descriptor.evidence_digest)
		WHERE descriptor.evidence_digest = $1`, expiredDigest).Scan(&deviceID, &observationID); err != nil {
		t.Fatalf("read expired inventory observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_package_changes (
			device_id, after_observation_id, kind, tap_key, token, change_kind,
			before_observation_id, after_facts, before_facts
		) VALUES ($1, $2, 'formula', 'homebrew/core', 'second', 'added', NULL, '{}'::jsonb, NULL)
	`, deviceID, observationID); err != nil {
		t.Fatalf("seed sustained package-change prefix: %v", err)
	}
	eligibleDigest := []byte{9}
	seedRetentionEvidence(ctx, t, harness, deviceID, eligibleDigest, true, false)

	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	first, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: NormalizedInventoryHistory, Policy: testPolicy{window: time.Hour, batch: 1}})
	if err != nil || first.AffectedCount() != 1 {
		t.Fatalf("first normalized Run() = %#v, %v", first, err)
	}
	var changes, eligibleObservations int
	var changesComplete bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_homebrew_inventory_package_changes),
			(SELECT count(*) FROM homebrew_inventory_observations WHERE device_id = $1 AND evidence_digest = $2),
			(SELECT package_changes_complete FROM homebrew_inventory_observations WHERE device_id = $1 AND observation_id = $3)
	`, deviceID, eligibleDigest, observationID).Scan(&changes, &eligibleObservations, &changesComplete); err != nil {
		t.Fatalf("read fair normalized retention effects: %v", err)
	}
	if changes != 1 || eligibleObservations != 1 || changesComplete {
		t.Fatalf("first fair normalized retention changes=%d eligible-observations=%d complete=%t, want 1/1/false", changes, eligibleObservations, changesComplete)
	}

	secondService := NewService(harness.ApplicationPool(), &recordingAppender{})
	second, err := secondService.Run(ctx, RunInput{RunID: uuid.NewString(), Class: NormalizedInventoryHistory, Policy: testPolicy{window: time.Hour, batch: 1}})
	if err != nil || second.AffectedCount() != 1 {
		t.Fatalf("second normalized Run() = %#v, %v", second, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_homebrew_inventory_package_changes),
			(SELECT count(*) FROM homebrew_inventory_observations WHERE device_id = $1 AND evidence_digest = $2)
	`, deviceID, eligibleDigest).Scan(&changes, &eligibleObservations); err != nil {
		t.Fatalf("read second fair normalized retention effects: %v", err)
	}
	if changes != 1 || eligibleObservations != 0 {
		t.Fatalf("second fair normalized retention changes=%d eligible-observations=%d, want 1/0", changes, eligibleObservations)
	}
}

func TestNormalizedHistoryRetentionFillsBatchWhenOneRelationHasNothingToDelete(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	expiredDigest, _ := seedRetentionInventory(ctx, t, harness)
	var deviceID, observationID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT descriptor.device_id, observation.observation_id
		FROM homebrew_inventory_evidence_descriptors AS descriptor
		JOIN homebrew_inventory_observations AS observation
		  ON (observation.device_id, observation.evidence_digest) = (descriptor.device_id, descriptor.evidence_digest)
		WHERE descriptor.evidence_digest = $1`, expiredDigest).Scan(&deviceID, &observationID); err != nil {
		t.Fatalf("read expired inventory observation: %v", err)
	}
	// Six expired package changes and no deletable observation: the observation
	// share of the batch has nothing to delete and must go to package changes.
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_package_changes (
			device_id, after_observation_id, kind, tap_key, token, change_kind,
			before_observation_id, after_facts, before_facts
		) SELECT $1, $2, 'formula', 'homebrew/core', 'extra-' || n, 'added', NULL, '{}'::jsonb, NULL
		FROM generate_series(1, 5) AS n`, deviceID, observationID); err != nil {
		t.Fatalf("seed expired package changes: %v", err)
	}
	var before int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_homebrew_inventory_package_changes`).Scan(&before); err != nil || before != 6 {
		t.Fatalf("seeded package changes = %d, %v; want 6", before, err)
	}

	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: NormalizedInventoryHistory, Policy: testPolicy{window: time.Hour, batch: 4}})
	if err != nil || result.AffectedCount() != 4 {
		t.Fatalf("normalized-history Run() = %#v, %v; want a full batch of 4 so the task keeps draining", result, err)
	}
	var left int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_homebrew_inventory_package_changes`).Scan(&left); err != nil || left != 2 {
		t.Fatalf("package changes left = %d, %v; want 2", left, err)
	}
}

func TestAuditRetentionKeepsEventsReferencedByUndeliveredOutbox(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	var deletableID, blockedID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
		INSERT INTO audit_events (event_type, occurred_at)
		VALUES ('foundation.started', clock_timestamp() - interval '2 hours')
		RETURNING id`).Scan(&deletableID); err != nil {
		t.Fatalf("seed deletable audit event: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `
		INSERT INTO audit_events (event_type, occurred_at)
		VALUES ('foundation.started', clock_timestamp() - interval '2 hours')
		RETURNING id`).Scan(&blockedID); err != nil {
		t.Fatalf("seed blocked audit event: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO outbox_events (topic, payload, created_at, available_at)
		VALUES ('audit.event-recorded', jsonb_build_object('auditEventId', $1::text), clock_timestamp() - interval '2 hours', clock_timestamp() - interval '2 hours')
	`, blockedID); err != nil {
		t.Fatalf("seed undelivered audit outbox event: %v", err)
	}

	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: AuditEvents, Policy: testPolicy{window: time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 1 {
		t.Fatalf("audit-events Run() = %#v, %v", result, err)
	}
	var deletable, blocked, pendingOutbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM audit_events WHERE id = $1),
			(SELECT count(*) FROM audit_events WHERE id = $2),
			(SELECT count(*) FROM outbox_events WHERE payload->>'auditEventId' = $2::text AND delivered_at IS NULL AND dead_lettered_at IS NULL)
	`, deletableID, blockedID).Scan(&deletable, &blocked, &pendingOutbox); err != nil {
		t.Fatalf("read audit retention effects: %v", err)
	}
	if deletable != 0 || blocked != 1 || pendingOutbox != 1 {
		t.Fatalf("audit retention deletable=%d blocked=%d pendingOutbox=%d", deletable, blocked, pendingOutbox)
	}
}

func TestDistinctRawRetentionRunsSerializeBeforeInventoryLocks(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	seedRetentionInventory(ctx, t, harness)
	seedExpiredRetentionPayload(ctx, t, harness, "03")
	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	start := make(chan struct{})
	results := make(chan Result, 2)
	errs := make(chan error, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			result, runErr := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: RawInventoryEvidence, Policy: testPolicy{window: time.Hour, batch: 1}})
			results <- result
			errs <- runErr
		}()
	}
	close(start)
	group.Wait()
	close(results)
	close(errs)
	var total int64
	for err := range errs {
		if err != nil {
			t.Fatalf("distinct raw retention run: %v", err)
		}
	}
	for result := range results {
		total += result.AffectedCount()
	}
	if total != 2 {
		t.Fatalf("distinct raw retention deleted %d payloads, want exactly two", total)
	}
	var payloads, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_payloads), (SELECT count(*) FROM retention_maintenance_receipts)`).Scan(&payloads, &receipts); err != nil {
		t.Fatalf("read distinct run effects: %v", err)
	}
	if payloads != 1 || receipts != 2 {
		t.Fatalf("distinct run effects payloads=%d receipts=%d", payloads, receipts)
	}
}

func TestTransientRetentionTombstonesExpiredDeviceSessionAndItsChallenge(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	deviceID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, 'retention session endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, deviceID); err != nil {
		t.Fatalf("seed terminal device authority endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, '\\x01'::bytea, 'active', clock_timestamp())`, keyID, deviceID); err != nil {
		t.Fatalf("seed terminal device authority key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at) VALUES ($1, $2, $3, '\\x02'::bytea, '\\x03'::bytea, 'device-session', 'pending', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour')`, challengeID, deviceID, keyID); err != nil {
		t.Fatalf("seed terminal device authority challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, '\\x04'::bytea, 'active', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour', clock_timestamp() - interval '1 hour')`, sessionID, deviceID, keyID, challengeID); err != nil {
		t.Fatalf("seed terminal device authority: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authority_receipts (
			idempotency_digest, operation, device_id, key_id, session_id,
			request_fingerprint, receipt, created_at
		) VALUES (
			'\\x05'::bytea, 'device-session', $1, $2, $3,
			'\\x06'::bytea, '{}'::jsonb, clock_timestamp() - interval '1 hour'
		)`, deviceID, keyID, sessionID); err != nil {
		t.Fatalf("seed durable session receipt: %v", err)
	}
	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: TransientAuthDeviceState, Policy: testPolicy{window: time.Minute, batch: 10}})
	if err != nil || result.AffectedCount() != 2 {
		t.Fatalf("transient Run() = %#v, %v", result, err)
	}
	var sessions, challenges int
	var sessionStatus, challengeStatus string
	var tokenDigest, challengeDigest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_sessions WHERE id = $1),
			(SELECT count(*) FROM device_authentication_challenges WHERE id = $2),
			(SELECT status FROM device_sessions WHERE id = $1),
			(SELECT status FROM device_authentication_challenges WHERE id = $2),
			(SELECT token_digest FROM device_sessions WHERE id = $1),
			(SELECT challenge_digest FROM device_authentication_challenges WHERE id = $2)
	`, sessionID, challengeID).Scan(&sessions, &challenges, &sessionStatus, &challengeStatus, &tokenDigest, &challengeDigest); err != nil {
		t.Fatalf("read transient cleanup: %v", err)
	}
	if sessions != 1 || challenges != 1 || sessionStatus != "expired" || challengeStatus != "expired" || string(tokenDigest) == "\x04" || string(challengeDigest) == "\x02" {
		t.Fatalf("transient tombstones sessions=%d challenges=%d session=%q challenge=%q token=%x digest=%x", sessions, challenges, sessionStatus, challengeStatus, tokenDigest, challengeDigest)
	}
}

func TestTransientRetentionTombstonesPolicyBootstrapEnrollmentSession(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	deviceID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, 'retention policy endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, deviceID); err != nil {
		t.Fatalf("seed policy bootstrap endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, '\\x01'::bytea, 'active', clock_timestamp())`, keyID, deviceID); err != nil {
		t.Fatalf("seed policy bootstrap key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at) VALUES ($1, $2, $3, '\\x02'::bytea, '\\x03'::bytea, 'device-session', 'pending', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour')`, challengeID, deviceID, keyID); err != nil {
		t.Fatalf("seed policy bootstrap challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, '\\x04'::bytea, 'active', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour', clock_timestamp() - interval '1 hour')`, sessionID, deviceID, keyID, challengeID); err != nil {
		t.Fatalf("seed policy bootstrap session: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO policy_signing_roots (
			epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version,
			nonce, ciphertext, tag, state, created_at
		) SELECT 1, instance_id, decode(repeat('06', 65), 'hex'), decode(repeat('07', 32), 'hex'), 1,
			decode(repeat('08', 12), 'hex'), decode(repeat('09', 32), 'hex'), decode(repeat('0a', 16), 'hex'),
			'active', clock_timestamp()
		FROM brewmdm_instance_identity WHERE singleton;
		UPDATE policy_state SET active_signing_epoch = 1 WHERE singleton;
	`); err != nil {
		t.Fatalf("seed policy signing authority: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO policy_bootstrap_entitlements (
			device_id, key_id, enrollment_session_id, key_fingerprint,
			device_authority_version, expected_policy_key_epoch, canonical_origin, created_at
		) VALUES ($1, $2, $3, decode(repeat('05', 32), 'hex'), 1, 1, 'https://example.test', clock_timestamp())
	`, deviceID, keyID, sessionID); err != nil {
		t.Fatalf("seed policy bootstrap entitlement: %v", err)
	}

	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: TransientAuthDeviceState, Policy: testPolicy{window: time.Minute, batch: 10}})
	if err != nil || result.AffectedCount() != 2 {
		t.Fatalf("transient Run() = %#v, %v", result, err)
	}
	var entitlementCount int
	var sessionStatus string
	var tokenDigest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM policy_bootstrap_entitlements WHERE enrollment_session_id = $1),
			(SELECT status FROM device_sessions WHERE id = $1),
			(SELECT token_digest FROM device_sessions WHERE id = $1)
	`, sessionID).Scan(&entitlementCount, &sessionStatus, &tokenDigest); err != nil {
		t.Fatalf("read policy bootstrap retention effects: %v", err)
	}
	if entitlementCount != 1 || sessionStatus != "expired" || string(tokenDigest) == "\x04" {
		t.Fatalf("policy bootstrap entitlement=%d session=%q token=%x", entitlementCount, sessionStatus, tokenDigest)
	}
}

func TestLookupReadsAnIndependentDeletionReceipt(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	seedRetentionInventory(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	committed, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: RawInventoryEvidence, Policy: testPolicy{window: time.Hour, batch: 10}})
	if err != nil {
		t.Fatalf("commit receipt: %v", err)
	}

	read, found, err := service.Lookup(ctx, committed.RunID())
	if err != nil || !found || read != committed {
		t.Fatalf("Lookup() = %#v, %t, %v; want %#v", read, found, err, committed)
	}
}

type testPolicy struct {
	window time.Duration
	batch  int
}

func (policy testPolicy) Window(Class) (time.Duration, bool) { return policy.window, true }
func (policy testPolicy) BatchSize(Class) (int, bool)        { return policy.batch, true }

type recordingAppender struct{ records []AuditRecord }

func (appender *recordingAppender) AppendRetentionMaintenance(_ context.Context, _ pgx.Tx, record AuditRecord) error {
	appender.records = append(appender.records, record)
	return nil
}

type failingAppender struct{}

func (failingAppender) AppendRetentionMaintenance(context.Context, pgx.Tx, AuditRecord) error {
	return errors.New("append failed")
}

// The transient scheduler probes session author references in the full schema.
func startTransientRetentionSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load canonical retention schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

// startRetentionSchema returns a harness holding the retention fragment subset,
// with the one FileVault audit function it depends on, built without the
// migration ledger, on its own clone of the binary's template.
func startRetentionSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	// The authentic audit CHECK in 1028 depends on this function from 916.
	// Load its actual definition, not a stub or the unrelated FileVault tables:
	// this reduced fixture also checks a total DELETE-grant allowlist.
	filevault, err := os.ReadFile("../../db/schema/000000000916_mdm_filevault_escrow.sql")
	if err != nil {
		t.Fatalf("read audit function dependency: %v", err)
	}
	start := bytes.Index(filevault, []byte("CREATE FUNCTION brewmdm_filevault_positive_bigint("))
	if start < 0 {
		t.Fatal("audit function dependency declaration not found")
	}
	definition := filevault[start:]
	const terminator = "\n$$;"
	end := bytes.Index(definition, []byte(terminator))
	if end < 0 {
		t.Fatal("audit function dependency terminator not found")
	}
	files["000000000916_mdm_filevault_escrow.sql"] = &fstest.MapFile{Data: definition[:end+len(terminator)]}
	for _, name := range []string{
		"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql",
		"000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000042_device_lifecycle.sql",
		"000000000050_inventory.sql", "000000000060_policy.sql", "000000000061_compliance.sql", "000000000070_oidc.sql",
		"000000000071_magic_link.sql", "000000000072_invitations.sql", "000000000073_admission_quotas.sql", "000000000074_retention.sql",
		"000000000075_operations.sql", "000000000076_recovery.sql", "000000000078_operation_retention.sql", "000000000082_device_groups.sql",
		"000000000084_endpoint_liveness.sql", "000000000085_operation_campaigns.sql", "000000000089_retention_depth.sql", "000000000098_endpoint_first_activity.sql", "000000000100_materialized_exports.sql", "000000000103_command_runner.sql", "000000000138_command_analytics.sql",
		"000000000141_command_analytics_user_origin.sql",
		"000000000143_endpoint_log_stream.sql",
		"000000000111_notification_catalogue.sql", "000000000112_notification_sinks.sql",
		"000000000119_notification_delivery_producers.sql", "000000000120_notification_rate_limits.sql",
		"000000000126_notification_configuration.sql", "000000000127_sbom_attestation.sql", "000000000148_catalogue_availability.sql",
		"000000000152_notification_management.sql", "000000000173_device_session_reader_capabilities.sql",
		"000000001028_mdm_ade_minimum_refusals.sql", "000000001170_notification_teams_automation.sql",
		"000000001620_notification_outbox.sql",
	} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned fragment names.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	// This fixture has only some of the tables that the sign-in retirement drops
	// (#1670), so it runs that fragment's own drops and passes over the rest.
	retired, err := filepath.Glob("../../db/schema/*_retire_local_sign_in_storage.sql")
	if err != nil || len(retired) != 1 {
		t.Fatalf("sign-in retirement fragments = %v, %v, want one", retired, err)
	}
	retirement, err := os.ReadFile(retired[0])
	if err != nil {
		t.Fatalf("read sign-in retirement fragment: %v", err)
	}
	drops := regexp.MustCompile(`(?m)^(?:DROP TABLE|ALTER TABLE public\.sessions)\s[^;]*;`).FindAll(retirement, -1)
	if len(drops) != 26 {
		t.Fatalf("sign-in retirement drops = %d, want 24 tables and 2 session changes", len(drops))
	}
	files[filepath.Base(retired[0])] = &fstest.MapFile{Data: bytes.ReplaceAll(bytes.Join(drops, []byte("\n")), []byte("DROP TABLE "), []byte("DROP TABLE IF EXISTS "))}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build retention schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func TestEndpointLogRetentionDeletesDiagnosticPayloadsAndAuditEventsByClass(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	var instanceID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	deviceID, ownerID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',clock_timestamp())`, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at) VALUES($1,'endpoint log retention','test','active',$2,clock_timestamp())`, deviceID, ownerID); err != nil {
		t.Fatal(err)
	}
	type endpointLogBatch struct {
		id, batchID, receiptID uuid.UUID
		class, age             string
	}
	batches := []endpointLogBatch{
		{id: uuid.New(), batchID: uuid.New(), receiptID: uuid.New(), class: "diagnostic", age: "2 hours"},
		{id: uuid.New(), batchID: uuid.New(), receiptID: uuid.New(), class: "diagnostic", age: "10 minutes"},
		{id: uuid.New(), batchID: uuid.New(), receiptID: uuid.New(), class: "audit", age: "10 minutes"},
	}
	for _, batch := range batches {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_log_stream_batches(
			id,instance_id,device_id,batch_id,first_sequence,last_sequence,record_count,payload,
			batch_sha256,payload_sha256,loss_ledger_sha256,signature,retention_class,received_at,receipt_id
		) VALUES($1,$2,$3,$4,1,1,1,decode('78','hex'),decode(repeat('ab',32),'hex'),
			decode(repeat('cd',32),'hex'),decode(repeat('ef',32),'hex'),decode(repeat('12',64),'hex'),
			$5,clock_timestamp() - $6::interval,$7)`, batch.id, instanceID, deviceID, batch.batchID, batch.class, batch.age, batch.receiptID); err != nil {
			t.Fatal(err)
		}
	}
	type refusedReceipt struct {
		id, batchID, receiptID uuid.UUID
		class, age             string
	}
	refusals := []refusedReceipt{
		{id: uuid.New(), batchID: uuid.New(), receiptID: uuid.New(), class: "diagnostic", age: "2 hours"},
		{id: uuid.New(), batchID: uuid.New(), receiptID: uuid.New(), class: "diagnostic", age: "10 minutes"},
	}
	for _, refusal := range refusals {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_log_stream_refused_receipts(
			id,instance_id,device_id,batch_id,first_sequence,last_sequence,batch_sha256,
			retention_class,received_at,receipt_id
		) VALUES($1,$2,$3,$4,1,1,decode(repeat('34',32),'hex'),$5,
			clock_timestamp() - $6::interval,$7)`, refusal.id, instanceID, deviceID, refusal.batchID, refusal.class, refusal.age, refusal.receiptID); err != nil {
			t.Fatal(err)
		}
	}
	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: EndpointLogDiagnostic, Policy: testPolicy{window: time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 2 {
		t.Fatalf("Run(%s)=%#v err=%v, want two expired rows (batch and refusal)", EndpointLogDiagnostic, result, err)
	}
	var diagnosticBatches, auditBatches, diagnosticRefusals int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM endpoint_log_stream_batches WHERE retention_class = 'diagnostic'),
			(SELECT count(*) FROM endpoint_log_stream_batches WHERE retention_class = 'audit'),
			(SELECT count(*) FROM endpoint_log_stream_refused_receipts WHERE retention_class = 'diagnostic')
	`).Scan(&diagnosticBatches, &auditBatches, &diagnosticRefusals); err != nil {
		t.Fatal(err)
	}
	if diagnosticBatches != 1 || auditBatches != 1 || diagnosticRefusals != 1 {
		t.Fatalf("recent diagnostic payloads batches=%d refusals=%d; audit batches=%d", diagnosticBatches, diagnosticRefusals, auditBatches)
	}

	type auditEvent struct {
		id    uuid.UUID
		age   string
		event string
	}
	events := []auditEvent{
		{id: uuid.New(), age: "2 hours", event: "batch-accepted"},
		{id: uuid.New(), age: "10 minutes", event: "batch-accepted"},
		{id: uuid.New(), age: "2 hours", event: "configuration-set"},
		{id: uuid.New(), age: "10 minutes", event: "configuration-set"},
		{id: uuid.New(), age: "2 hours", event: "records-queried"},
		{id: uuid.New(), age: "10 minutes", event: "records-queried"},
	}
	for _, event := range events {
		var err error
		switch event.event {
		case "batch-accepted":
			_, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_log_stream_audit_events(
				id,instance_id,device_id,batch_id,event,occurred_at
			) VALUES($1,$2,$3,$4,'batch-accepted',clock_timestamp() - $5::interval)`, event.id, instanceID, deviceID, batches[2].id, event.age)
		case "configuration-set":
			_, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_log_stream_audit_events(
				id,instance_id,device_id,actor_user_id,event,prior_state,new_state,configuration_expires_at,occurred_at
			) VALUES($1,$2,$3,$4,'configuration-set','disabled','enabled',clock_timestamp() + interval '1 hour',clock_timestamp() - $5::interval)`, event.id, instanceID, deviceID, ownerID, event.age)
		case "records-queried":
			_, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_log_stream_audit_events(
				id,instance_id,device_id,actor_user_id,event,occurred_at
			) VALUES($1,$2,$3,$4,'records-queried',clock_timestamp() - $5::interval)`, event.id, instanceID, deviceID, ownerID, event.age)
		}
		if err != nil {
			t.Fatalf("seed %s audit event: %v", event.event, err)
		}
	}
	result, err = service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: EndpointLogAudit, Policy: testPolicy{window: time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 3 {
		t.Fatalf("Run(%s)=%#v err=%v, want three expired audit events", EndpointLogAudit, result, err)
	}
	var expired, fresh int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE id = ANY($1::uuid[])),
			(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE id = ANY($2::uuid[]))
	`, []uuid.UUID{events[0].id, events[2].id, events[4].id}, []uuid.UUID{events[1].id, events[3].id, events[5].id}).Scan(&expired, &fresh); err != nil {
		t.Fatal(err)
	}
	if expired != 0 || fresh != 3 {
		t.Fatalf("audit event retention expired/fresh=%d/%d, want 0/3", expired, fresh)
	}
}

func seedOperationGroupProvenance(ctx context.Context, t *testing.T, harness *testdb.Harness, operationID, endpointID uuid.UUID) {
	t.Helper()
	var creatorID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT creator_user_id FROM operations WHERE id = $1`, operationID).Scan(&creatorID); err != nil {
		t.Fatalf("read operation creator: %v", err)
	}
	groupID := uuid.New()
	digest := bytes.Repeat([]byte{9}, 32)
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin group provenance seed: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups (id, name, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1, 'retention group', 1, $2, clock_timestamp(), clock_timestamp())`, []any{groupID, creatorID}},
		{`INSERT INTO device_group_revisions (group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1, 1, 'retention group', $2, $3, clock_timestamp())`, []any{groupID, digest, creatorID}},
		{`INSERT INTO device_group_memberships (group_id, revision, endpoint_id) VALUES ($1, 1, $2)`, []any{groupID, endpointID}},
		{`INSERT INTO operation_device_group_provenance (operation_id, group_id, revision, name_snapshot, membership_digest, membership_count) VALUES ($1, $2, 1, 'retention group', $3, 1)`, []any{operationID, groupID, digest}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed group provenance: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit group provenance seed: %v", err)
	}
}

func seedTerminalRetentionOperation(ctx context.Context, t *testing.T, harness *testdb.Harness, expired bool) (uuid.UUID, uuid.UUID) {
	t.Helper()
	creatorID, operationID, endpointID, keyID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	var terminalAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&terminalAt); err != nil {
		t.Fatalf("read operation seed time: %v", err)
	}
	if expired {
		terminalAt = terminalAt.Add(-2 * time.Hour)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, role, state, created_at) VALUES ($1, 'owner', 'active', $2)`, []any{creatorID, terminalAt}},
		{`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at) VALUES ($1, 'retention operation endpoint', 'test', 'active', $2, $3)`, []any{endpointID, creatorID, terminalAt}},
		{`INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, '\\x01'::bytea, 'active', $3)`, []any{keyID, endpointID, terminalAt}},
		{`INSERT INTO operations (id, creator_kind, creator_user_id, command_kind, package_kind, package_identity, target_snapshot_digest, target_snapshot_json, request_digest, request_json, protocol_version, created_at, expires_at) VALUES ($1, 'console-user', $2, 'homebrew-install', 'formula', 'homebrew/core/retention', '\\x01'::bytea, '\\x01'::bytea, $3, '\\x01'::bytea, 1, $4::timestamptz, $4::timestamptz + interval '1 day')`, []any{operationID, creatorID, operationID[:], terminalAt}},
		{`INSERT INTO operation_targets (operation_id, endpoint_id, active_key_id, active_key_fingerprint, authority_version, policy_effective_revision, policy_envelope_digest, state, next_eligible_at, current_delivery_attempt_id, created_at, terminal_at, terminal_disposition) VALUES ($1, $2, $3, '\\x01'::bytea, 1, 1, '\\x01'::bytea, 'succeeded', $4, NULL, $4, $4, 'succeeded')`, []any{operationID, endpointID, keyID, terminalAt}},
	} {
		_, err := harness.ApplicationPool().Exec(ctx, statement.sql, statement.args...)
		if err != nil {
			t.Fatalf("seed terminal operation: %v", err)
		}
	}
	return operationID, endpointID
}

func seedTerminalRetentionOperationEvidence(ctx context.Context, t *testing.T, harness *testdb.Harness, operationID, endpointID uuid.UUID) {
	t.Helper()
	attemptID := uuid.New()
	offerDigest := bytes.Repeat([]byte{1}, 32)
	manifestDigest := bytes.Repeat([]byte{2}, 32)
	containmentDigest := bytes.Repeat([]byte{3}, 32)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO operation_delivery_attempts (
			id, operation_id, endpoint_id, attempt_number, offer_digest, offer_json,
			state, offered_at, lease_expires_at, terminal_at, terminal_disposition
		) VALUES ($1, $2, $3, 1, $4, '\x01'::bytea, 'completed',
			clock_timestamp() - interval '2 hours', clock_timestamp() - interval '119 minutes',
			clock_timestamp() - interval '2 hours', 'succeeded')
	`, attemptID, operationID, endpointID, offerDigest); err != nil {
		t.Fatalf("seed terminal attempt: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE operation_targets SET current_delivery_attempt_id = $1
		WHERE operation_id = $2 AND endpoint_id = $3
	`, attemptID, operationID, endpointID); err != nil {
		t.Fatalf("bind terminal attempt to target: %v", err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO operation_acknowledgements (delivery_attempt_id, operation_id, endpoint_id, offer_digest, request_digest, request_json, receipt_json, journal_digest, acknowledged_at) VALUES ($1, $2, $3, $4, '\x01'::bytea, '\x01'::bytea, '\x01'::bytea, '\x01'::bytea, clock_timestamp() - interval '2 hours')`, []any{attemptID, operationID, endpointID, offerDigest}},
		{`INSERT INTO operation_starts (delivery_attempt_id, operation_id, endpoint_id, offer_digest, request_digest, request_json, receipt_json, pre_state_digest, policy_effective_revision, policy_envelope_digest, started_at) VALUES ($1, $2, $3, $4, '\x01'::bytea, '\x01'::bytea, '\x01'::bytea, '\x01'::bytea, 1, '\x01'::bytea, clock_timestamp() - interval '2 hours')`, []any{attemptID, operationID, endpointID, offerDigest}},
		{`INSERT INTO operation_output_chunks (operation_id, endpoint_id, delivery_attempt_id, offer_digest, ordinal, payload_digest, payload, chunk_json, receipt_json, accepted_at) VALUES ($1, $2, $3, $4, 0, '\x01'::bytea, '\x01'::bytea, '\x01'::bytea, '\x01'::bytea, clock_timestamp() - interval '2 hours')`, []any{operationID, endpointID, attemptID, offerDigest}},
		{`INSERT INTO operation_output_manifests (operation_id, endpoint_id, delivery_attempt_id, offer_digest, manifest_digest, manifest_json, chunk_digests, aggregate_payload_digest, chunk_count, redacted_bytes, capture_disposition, truncated, accepted_at) VALUES ($1, $2, $3, $4, $5, '\x01'::bytea, '[]'::jsonb, '\x01'::bytea, 0, 0, 'not-captured', false, clock_timestamp() - interval '2 hours')`, []any{operationID, endpointID, attemptID, offerDigest, manifestDigest}},
		{`INSERT INTO homebrew_containment_reports (device_id, execution_id, request_digest, operation, target_kind, target_identity, effective_revision, authenticated_envelope_digest, plan_digest, pre_state_digest, post_state_digest, outcome, compliance_status, accepted_at) VALUES ($1, $2, $3, 'install', 'formula', 'homebrew/core/retention', 1, 'envelope', 'plan', 'pre-state', 'post-state', 'executed-contained', 'compliant', clock_timestamp() - interval '2 hours')`, []any{endpointID, operationID, containmentDigest}},
		{`INSERT INTO operation_result_receipts (operation_id, endpoint_id, delivery_attempt_id, offer_digest, result_digest, result_json, receipt_json, journal_digest, post_state_digest, manifest_digest, containment_report_digest, terminal_state, terminal_disposition, accepted_at) VALUES ($1, $2, $3, $4, '\x01'::bytea, '\x01'::bytea, '\x01'::bytea, '\x01'::bytea, NULL, $5, $6, 'succeeded', 'succeeded', clock_timestamp() - interval '2 hours')`, []any{operationID, endpointID, attemptID, offerDigest, manifestDigest, containmentDigest}},
		{`INSERT INTO operation_create_receipts (idempotency_digest, request_fingerprint, operation_id, created_at) VALUES ($1, '\x01'::bytea, $2, clock_timestamp() - interval '2 hours')`, []any{bytes.Repeat([]byte{4}, 32), operationID}},
		{`INSERT INTO operation_cancel_receipts (idempotency_digest, request_fingerprint, operation_id, cancelled_at) VALUES ($1, '\x01'::bytea, $2, clock_timestamp() - interval '2 hours')`, []any{bytes.Repeat([]byte{5}, 32), operationID}},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed terminal operation evidence: %v", err)
		}
	}
}

func seedRetentionInventory(ctx context.Context, t *testing.T, harness *testdb.Harness) ([]byte, []byte) {
	t.Helper()
	deviceID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'retention inventory endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp())`, deviceID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	expired := []byte{1}
	fresh := []byte{2}
	seedRetentionEvidence(ctx, t, harness, deviceID, expired, true, true)
	seedRetentionEvidence(ctx, t, harness, deviceID, fresh, false, false)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at, data) VALUES ('foundation.started', clock_timestamp(), '{}'::jsonb)`); err != nil {
		t.Fatalf("seed audit: %v", err)
	}
	return expired, fresh
}

func seedExpiredRetentionPayload(ctx context.Context, t *testing.T, harness *testdb.Harness, hexadecimal string) {
	t.Helper()
	deviceID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'retention payload endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp())`, deviceID); err != nil {
		t.Fatalf("seed extra endpoint: %v", err)
	}
	var digest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT decode($1, 'hex')`, hexadecimal).Scan(&digest); err != nil {
		t.Fatalf("decode extra digest: %v", err)
	}
	seedRetentionEvidence(ctx, t, harness, deviceID, digest, true, false)
}

func seedRetentionEvidence(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID uuid.UUID, digest []byte, expired, withState bool) {
	t.Helper()
	var createdAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&createdAt); err != nil {
		t.Fatalf("read seed time: %v", err)
	}
	if expired {
		createdAt = createdAt.Add(-2 * time.Hour)
	}
	observationID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, deviceID, digest, createdAt); err != nil {
		t.Fatalf("seed inventory descriptor: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_payloads (device_id, evidence_digest, compressed_payload, created_at) VALUES ($1, $2, '\\x01'::bytea, $3)`, deviceID, digest, createdAt); err != nil {
		t.Fatalf("seed inventory payload: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_inventory_observations (
			device_id, observation_id, collected_at, accepted_at, agent_version, homebrew_version,
			content_hash, evidence_digest, became_current, projection_outcome,
			last_seen_collected_at, last_seen_accepted_at
		) VALUES ($1, $2, $3, $3, 'agent', 'brew', $4, $5, true, 'baseline', $3, $3)
	`, deviceID, observationID, createdAt, "hash-"+observationID.String(), digest); err != nil {
		t.Fatalf("seed inventory evidence: %v", err)
	}
	if !withState {
		return
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at) VALUES ($1, $2, $2, $3, $4, '[]'::jsonb, $3)`, deviceID, observationID, createdAt, "hash-"+observationID.String()); err != nil {
		t.Fatalf("seed normalized inventory head: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts) VALUES ($1, 'formula', 'homebrew/core', 'example', $2, $3, '{}'::jsonb)`, deviceID, observationID, createdAt); err != nil {
		t.Fatalf("seed normalized inventory current state: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_package_changes (
			device_id, after_observation_id, kind, tap_key, token, change_kind, before_observation_id, after_facts, before_facts
		) VALUES ($1, $2, 'formula', 'homebrew/core', 'example', 'added', NULL, '{}'::jsonb, NULL)
	`, deviceID, observationID); err != nil {
		t.Fatalf("seed normalized inventory state: %v", err)
	}
}

func insertFreshObservationForEvidence(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID uuid.UUID, digest []byte) {
	t.Helper()
	transaction, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin fresh observation: %v", err)
	}
	defer func() { _ = transaction.Rollback(ctx) }() // no-op after commit.
	insertFreshObservationForEvidenceTx(ctx, t, transaction, deviceID, digest)
	if err := transaction.Commit(ctx); err != nil {
		t.Fatalf("commit fresh observation: %v", err)
	}
}

func insertFreshObservationForEvidenceTx(ctx context.Context, t *testing.T, transaction pgx.Tx, deviceID uuid.UUID, digest []byte) {
	t.Helper()
	observationID := uuid.New()
	if _, err := transaction.Exec(ctx, `
		INSERT INTO homebrew_inventory_observations (
			device_id, observation_id, collected_at, accepted_at, agent_version, homebrew_version,
			content_hash, evidence_digest, became_current, projection_outcome,
			last_seen_collected_at, last_seen_accepted_at
		) VALUES ($1, $2, clock_timestamp(), clock_timestamp(), 'agent', 'brew', $3, $4, false, 'out-of-order', clock_timestamp(), clock_timestamp())
	`, deviceID, observationID, "fresh-hash-"+observationID.String(), digest); err != nil {
		t.Fatalf("insert fresh observation: %v", err)
	}
}

func TestRunConcurrentSameRunIsIdempotentAndDeletesOneBoundedBatch(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	seedRetentionInventory(ctx, t, harness)
	seedExpiredRetentionPayload(ctx, t, harness, "03")
	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	input := RunInput{RunID: uuid.NewString(), Class: RawInventoryEvidence, Policy: testPolicy{window: time.Hour, batch: 1}}

	start := make(chan struct{})
	results := make(chan Result, 2)
	errs := make(chan error, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			result, err := service.Run(ctx, input)
			results <- result
			errs <- err
		}()
	}
	close(start)
	group.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Run() error = %v", err)
		}
	}
	var first Result
	for result := range results {
		if first.RunID() == "" {
			first = result
			continue
		}
		if result != first {
			t.Fatalf("concurrent results differ: %#v / %#v", first, result)
		}
	}
	if first.AffectedCount() != 1 {
		t.Fatalf("affected count = %d, want one bounded batch", first.AffectedCount())
	}
	var remaining, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM homebrew_inventory_evidence_payloads),
			(SELECT count(*) FROM retention_maintenance_receipts WHERE run_id = $1)
	`, input.RunID).Scan(&remaining, &receipts); err != nil {
		t.Fatalf("read concurrent effects: %v", err)
	}
	if remaining != 2 || receipts != 1 {
		t.Fatalf("concurrent effects remaining=%d receipts=%d", remaining, receipts)
	}
}

func TestRunRejectsUnsupportedRetentionClassesWithoutTouchingRawEvidence(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	seedRetentionInventory(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), &recordingAppender{})

	_, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: Class("unsupported"), Policy: testPolicy{window: time.Hour, batch: 10}})
	if !errors.Is(err, ErrUnsupportedClass) {
		t.Fatalf("Run() error = %v, want unsupported class", err)
	}
	var payloads, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_payloads), (SELECT count(*) FROM retention_maintenance_receipts)`).Scan(&payloads, &receipts); err != nil {
		t.Fatalf("read cross-class effects: %v", err)
	}
	if payloads != 2 || receipts != 0 {
		t.Fatalf("cross-class effects payloads=%d receipts=%d", payloads, receipts)
	}
}

func TestRunRollsBackDeletionWhenRetentionAuditCannotAppend(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	seedRetentionInventory(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), failingAppender{})

	_, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: RawInventoryEvidence, Policy: testPolicy{window: time.Hour, batch: 10}})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Run() error = %v, want unavailable", err)
	}
	var payloads, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_payloads), (SELECT count(*) FROM retention_maintenance_receipts)`).Scan(&payloads, &receipts); err != nil {
		t.Fatalf("read rollback effects: %v", err)
	}
	if payloads != 2 || receipts != 0 {
		t.Fatalf("rollback effects payloads=%d receipts=%d", payloads, receipts)
	}
}

// The status reports are pruned after the inventory removals commit, so a
// failed sweep keeps those removals, their audit entry and the run's receipt.
func TestRunKeepsInventoryRemovalsWhenTheStatusReportSweepFails(t *testing.T) {
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	device, expired := uuid.New(), []byte{1}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1, 'sweep failure fixture', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, device); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	seedRetentionEvidence(ctx, t, harness, device, expired, true, false)
	// The window is a day or more, as a policy's is: status reports are not
	// pruned under a shorter one.
	for _, query := range []string{
		`UPDATE homebrew_inventory_evidence_payloads SET created_at = created_at - interval '60 days'`,
		`UPDATE homebrew_inventory_observations SET accepted_at = accepted_at - interval '60 days', collected_at = collected_at - interval '60 days', last_seen_accepted_at = last_seen_accepted_at - interval '60 days', last_seen_collected_at = last_seen_collected_at - interval '60 days'`,
	} {
		if _, err := harness.MigrationPool().Exec(ctx, query); err != nil {
			t.Fatalf("age the inventory evidence: %v", err)
		}
	}
	seedExpiredStatusReport(ctx, t, harness)

	appender := &failingSecondAppender{}
	_, err := NewService(harness.ApplicationPool(), appender).Run(ctx, RunInput{RunID: uuid.NewString(), Class: RawInventoryEvidence, Policy: testPolicy{window: 30 * 24 * time.Hour, batch: 10}})
	if !errors.Is(err, ErrUnavailable) || appender.calls != 2 {
		t.Fatalf("Run() error = %v after %d audit entries, want the second to fail", err, appender.calls)
	}
	var payloads, receipts, reports int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_payloads),
		(SELECT count(*) FROM retention_maintenance_receipts),
		(SELECT count(*) FROM mdm_declaration_status_reports WHERE report<>'{}'::jsonb)`).Scan(&payloads, &receipts, &reports); err != nil {
		t.Fatal(err)
	}
	if payloads != 0 || receipts != 1 || reports != 1 {
		t.Fatalf("after a failed sweep payloads=%d receipts=%d whole reports=%d, want 0, 1 and 1", payloads, receipts, reports)
	}
}

type failingSecondAppender struct{ calls int }

func (appender *failingSecondAppender) AppendRetentionMaintenance(context.Context, pgx.Tx, AuditRecord) error {
	if appender.calls++; appender.calls > 1 {
		return errors.New("append failed")
	}
	return nil
}

func TestRetentionSchemaGrantsDeleteOnlyToRetentionBoundedRelations(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()

	// This is a total allowlist, not merely a collection of expected grants:
	// retention must not silently broaden brewmdm_app's destructive authority.
	// Bounded non-retention owners also delete their own projections: inventory
	// acceptance replaces current packages, catalogue availability replaces its
	// current disagreement projection, and quota admission expires its own
	// buckets, and notification settings manage hosts, sinks and
	// subscriptions. Every other relation here is an implemented retention class.
	want := []string{
		"admission_resolved_identity_quota_buckets",
		"audit_events",
		"catalogue_availability_current_disagreements",
		"command_analytics_counters",
		"command_analytics_user_origin_statuses",
		"command_analytics_user_origin_windows",
		"command_analytics_windows",
		"command_failure_receipts",
		"command_output_chunks",
		"command_results",
		"device_authentication_challenges",
		"device_authority_admission",
		"device_authority_receipts",
		"device_enrollment_claims",
		"device_homebrew_inventory_current_packages",
		"device_homebrew_inventory_package_changes",
		"device_key_rotation_challenges",
		"device_key_rotation_operations",
		"device_key_rotation_terminal_replays",
		"device_sessions",
		"endpoint_log_stream_audit_events",
		"endpoint_log_stream_batches",
		"endpoint_log_stream_refused_receipts",
		"homebrew_inventory_evidence_payloads",
		"homebrew_inventory_observations",
		"materialized_export_artifacts",
		"materialized_export_audit_events",
		"materialized_export_jobs",
		"mdm_ade_minimum_refusal_slots",
		"notification_allowed_hosts",
		"notification_deliveries",
		"notification_delivery_rate_drops",
		"notification_delivery_rate_windows",
		"notification_event_records",
		"notification_paused_drops",
		"notification_sinks",
		"notification_subscriptions",
		"oidc_authorization_attempts",
		"operation_acknowledgements",
		"operation_cancel_receipts",
		"operation_create_receipts",
		"operation_dead_letters",
		"operation_delivery_attempts",
		"operation_failure_receipts",
		"operation_output_chunks",
		"operation_output_manifests",
		"operation_result_receipts",
		"operation_starts",
		"operation_targets",
		"operations",
		"outbox_events",
		"sbom_attestation_artifact_inventory_selections",
		"sbom_attestation_artifacts",
		"sessions",
	}
	rows, err := harness.ApplicationPool().Query(ctx, `
		SELECT DISTINCT table_name
		FROM information_schema.role_table_grants
		WHERE grantee = current_user
		  AND table_schema = 'public'
		  AND privilege_type = 'DELETE'
		ORDER BY table_name`)
	if err != nil {
		t.Fatalf("list application DELETE privileges: %v", err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var relation string
		if err := rows.Scan(&relation); err != nil {
			t.Fatalf("scan application DELETE privilege: %v", err)
		}
		got = append(got, relation)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate application DELETE privileges: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("application DELETE allowlist = %#v, want %#v", got, want)
	}
	var endpointLogAuditDeleteAllowed bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT has_table_privilege(current_user, 'endpoint_log_stream_audit_events', 'DELETE')`).Scan(&endpointLogAuditDeleteAllowed); err != nil {
		t.Fatalf("inspect endpoint-log audit DELETE privilege: %v", err)
	}
	if !endpointLogAuditDeleteAllowed {
		t.Fatal("application role lacks DELETE privilege on endpoint_log_stream_audit_events")
	}

	for _, relation := range []string{
		"command_delivery_attempts",
		"command_invocations",
		"command_targets",
		"homebrew_inventory_evidence_descriptors",
		"device_homebrew_inventory_heads",
		"notification_audit_events",
		"notification_event_catalogue",
		"outbox_delivery_receipts",
		"sbom_attestation_export_bulk_reads",
		"users",
		"admission_global_quota_buckets",
	} {
		var allowed bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT has_table_privilege(current_user, $1, 'DELETE')`, relation).Scan(&allowed); err != nil {
			t.Fatalf("inspect forbidden DELETE privilege for %s: %v", relation, err)
		}
		if allowed {
			t.Fatalf("application role has forbidden DELETE privilege on %s", relation)
		}
	}
}

func TestRetentionSchemaProvidesIndexedDiscoveryAndIncomingFKProbes(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()

	// This is a total catalog contract for the retention query sources. Candidate
	// indexes cover every cutoff/order tuple; incoming-FK probe indexes cover
	// every EXISTS/NOT EXISTS relationship used to choose delete vs tombstone.
	want := map[string]struct{}{
		"retention_raw_inventory_payload_candidates_idx":       {},
		"retention_inventory_observation_candidates_idx":       {},
		"retention_inventory_current_observation_idx":          {},
		"retention_inventory_change_before_observation_idx":    {},
		"retention_outbox_audit_event_id_idx":                  {},
		"retention_notification_intent_candidates_idx":         {},
		"retention_notification_intent_record_idx":             {},
		"retention_notification_delivery_candidates_idx":       {},
		"retention_notification_delivery_record_idx":           {},
		"retention_notification_rate_drop_candidates_idx":      {},
		"retention_notification_rate_drop_window_idx":          {},
		"retention_notification_rate_drop_record_idx":          {},
		"retention_notification_paused_drop_candidates_idx":    {},
		"retention_notification_paused_drop_record_idx":        {},
		"retention_notification_event_record_candidates_idx":   {},
		"retention_oidc_attempt_candidates_idx":                {},
		"retention_browser_session_candidates_idx":             {},
		"retention_device_admission_candidates_idx":            {},
		"retention_device_auth_challenge_candidates_idx":       {},
		"retention_enrollment_claim_candidates_idx":            {},
		"retention_rotation_replay_candidates_idx":             {},
		"retention_rotation_challenge_candidates_idx":          {},
		"retention_rotation_operation_candidates_idx":          {},
		"retention_device_session_candidates_idx":              {},
		"retention_authority_receipt_claim_idx":                {},
		"retention_authority_receipt_session_idx":              {},
		"retention_rotation_operation_initiating_session_idx":  {},
		"retention_rotation_operation_replacement_session_idx": {},
		"retention_device_session_lifecycle_operation_idx":     {},
		"retention_policy_bootstrap_entitlement_session_idx":   {},
	}
	rows, err := harness.ApplicationPool().Query(ctx, `
		SELECT indexname
		FROM pg_indexes
		WHERE schemaname = 'public'
		  AND indexname LIKE 'retention_%'
		  AND indexname NOT IN (
		      'retention_maintenance_receipts_pkey',
		      'retention_maintenance_cursors_pkey',
		      'retention_runtime_policy_pkey',
		      'retention_runtime_policy_receipts_pkey'
		  )
		ORDER BY indexname`)
	if err != nil {
		t.Fatalf("list retention discovery indexes: %v", err)
	}
	defer rows.Close()
	got := map[string]struct{}{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan retention discovery index: %v", err)
		}
		got[name] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate retention discovery indexes: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("retention discovery indexes = %#v, want %#v", got, want)
	}
}
