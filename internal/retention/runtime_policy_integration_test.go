package retention

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

// Every retention table seeded by copying from the runtime policy singleton is
// empty after a clean schema apply, because the schema copies the row before
// the application writes it. Ensure is the only thing that closes that gap, so
// this exercises the REAL schema rather than a curated subset: the curated
// subset omits these files entirely, and the to_regclass guards then skip the
// seeds silently, which is how a database that could not boot passed CI.
func TestRuntimePolicySeedsEveryDependentRetentionTableOnCleanFullSchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("dbschema.Source() error = %v", err)
	}
	harness := testdb.StartWithSchema(t, source)
	service := NewRuntimePolicyService(harness.ApplicationPool(), &recordingRuntimePolicyAppender{})
	if err := service.Ensure(ctx); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	for _, table := range []string{
		"retention_runtime_policy",
		"advisory_finding_transition_retention",
		"vetted_command_result_retention",
	} {
		var rows int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&rows); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if rows != 1 {
			t.Fatalf("%s rows = %d, want exactly one row seeded from the runtime policy", table, rows)
		}
	}
}

func TestRuntimePolicySeedsProtocolDefaultsOnCleanSchema(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	appender := &recordingRuntimePolicyAppender{}
	service := NewRuntimePolicyService(harness.ApplicationPool(), appender)

	if err := service.Ensure(ctx); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	policy, err := service.Current(ctx)
	if err != nil {
		t.Fatalf("Current() error = %v", err)
	}
	want := RuntimePolicy{
		RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RawEvidenceRetentionDays,
		HistoryRetentionDays:      limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
		MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1RetentionDeletionCadenceSeconds,
		MaintenanceBatchSize:      limits.RetentionMaintenanceV1RetentionDeletionBatchSize,
		Revision:                  1,
	}
	if policy != want {
		t.Fatalf("Current() = %#v, want %#v", policy, want)
	}

	var rows int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM retention_runtime_policy`).Scan(&rows); err != nil {
		t.Fatalf("count runtime policies: %v", err)
	}
	if rows != 1 {
		t.Fatalf("runtime policy rows = %d, want singleton", rows)
	}
	if len(appender.events) != 0 {
		t.Fatalf("default seeding emitted audit events: %#v", appender.events)
	}
}

func TestRuntimePolicyUpdateRevalidatesFreshGovernanceMutationAndReplaysExactly(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	appender := &recordingRuntimePolicyAppender{}
	service := NewRuntimePolicyService(harness.ApplicationPool(), appender)
	if err := service.Ensure(ctx); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	ownerID, sessionID := seedRuntimePolicyOwner(ctx, t, harness, "owner", true)
	selection := RuntimePolicySelection{
		RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays,
		HistoryRetentionDays:      limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
		MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds,
		MaintenanceBatchSize:      limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum,
	}
	request, err := NewRuntimePolicyUpdateRequest(ownerID.String(), sessionID.String(), 1, "retention-policy-key-1", selection)
	if err != nil {
		t.Fatalf("NewRuntimePolicyUpdateRequest() error = %v", err)
	}

	updated, err := service.Update(ctx, request)
	if err != nil || updated.Status != RuntimePolicyUpdated || updated.Policy.Revision != 2 {
		t.Fatalf("Update() = %#v, %v", updated, err)
	}
	replayed, err := service.Update(ctx, request)
	if err != nil || replayed.Status != RuntimePolicyReplayed || replayed.Policy != updated.Policy {
		t.Fatalf("replayed Update() = %#v, %v; want %#v", replayed, err, updated.Policy)
	}
	if events := appender.Events(); len(events) != 1 || events[0].ActorOwnerUserID != ownerID || events[0].Revision != 2 || events[0].OccurredAt.IsZero() {
		t.Fatalf("runtime policy audit = %#v", events)
	}

	mismatched, err := NewRuntimePolicyUpdateRequest(ownerID.String(), sessionID.String(), 2, "retention-policy-key-1", RuntimePolicySelection{
		RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
		HistoryRetentionDays:      limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
		MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds,
		MaintenanceBatchSize:      limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum,
	})
	if err != nil {
		t.Fatalf("mismatched request: %v", err)
	}
	if _, err := service.Update(ctx, mismatched); !errors.Is(err, ErrRuntimePolicyConflict) {
		t.Fatalf("mismatched replay error = %v, want conflict", err)
	}

	// Retention writes are routine since owner decision P4 (#1550): a stale
	// sign-in proof passes authority, so this request reaches the revision
	// check and conflicts on its out-of-date expected revision, changing
	// nothing. (Until P4 it was refused as forbidden.)
	staleOwnerID, staleSessionID := seedRuntimePolicyOwner(ctx, t, harness, "owner", false)
	stale, err := NewRuntimePolicyUpdateRequest(staleOwnerID.String(), staleSessionID.String(), 1, "retention-policy-key-stale", selection)
	if err != nil {
		t.Fatalf("stale request: %v", err)
	}
	if _, err := service.Update(ctx, stale); !errors.Is(err, ErrRuntimePolicyConflict) {
		t.Fatalf("stale freshness error = %v, want the revision conflict past authority", err)
	}

	unboundOwnerID, unboundOwnerSessionID := seedRuntimePolicyOwner(ctx, t, harness, "owner", true)
	bindRuntimeSession(ctx, t, harness, unboundOwnerSessionID, uuid.Nil)
	unboundOwner, err := NewRuntimePolicyUpdateRequest(unboundOwnerID.String(), unboundOwnerSessionID.String(), 2, "retention-policy-key-unbound-owner", selection)
	if err != nil {
		t.Fatalf("unbound Owner request: %v", err)
	}
	if _, err := service.Update(ctx, unboundOwner); !errors.Is(err, ErrRuntimePolicyForbidden) {
		t.Fatalf("Owner session without an identity error = %v, want forbidden", err)
	}

	adminID, adminSessionID := seedRuntimePolicyOwner(ctx, t, harness, "admin", true)
	admin, err := NewRuntimePolicyUpdateRequest(adminID.String(), adminSessionID.String(), 2, "retention-policy-key-admin", selection)
	if err != nil {
		t.Fatalf("admin request: %v", err)
	}
	adminUpdated, err := service.Update(ctx, admin)
	if err != nil || adminUpdated.Status != RuntimePolicyUpdated || adminUpdated.Policy.Revision != 3 {
		t.Fatalf("Admin Update() = %#v, %v, want GovernanceMutate", adminUpdated, err)
	}

	for _, role := range []string{"operator", "auditor"} {
		userID, roleSessionID := seedRuntimePolicyOwner(ctx, t, harness, role, true)
		request, err := NewRuntimePolicyUpdateRequest(userID.String(), roleSessionID.String(), 3, "retention-policy-key-"+role, selection)
		if err != nil {
			t.Fatalf("%s request: %v", role, err)
		}
		if _, err := service.Update(ctx, request); !errors.Is(err, ErrRuntimePolicyForbidden) {
			t.Fatalf("%s error = %v, want forbidden", role, err)
		}
	}
}

func TestRuntimePolicyConcurrentCASHasOneWinner(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	service := NewRuntimePolicyService(harness.ApplicationPool(), &recordingRuntimePolicyAppender{})
	if err := service.Ensure(ctx); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	ownerID, sessionID := seedRuntimePolicyOwner(ctx, t, harness, "owner", true)
	selections := []RuntimePolicySelection{
		{
			RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays,
			HistoryRetentionDays:      limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
			MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds,
			MaintenanceBatchSize:      limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum,
		},
		{
			RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
			HistoryRetentionDays:      limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
			MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds,
			MaintenanceBatchSize:      limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum,
		},
	}
	start := make(chan struct{})
	errs := make(chan error, 2)
	var group sync.WaitGroup
	for index, selection := range selections {
		request, err := NewRuntimePolicyUpdateRequest(ownerID.String(), sessionID.String(), 1, "retention-concurrent-"+string(rune('a'+index)), selection)
		if err != nil {
			t.Fatalf("request %d: %v", index, err)
		}
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			_, err := service.Update(ctx, request)
			errs <- err
		}()
	}
	close(start)
	group.Wait()
	close(errs)
	var successes, conflicts int
	for err := range errs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrRuntimePolicyConflict):
			conflicts++
		default:
			t.Fatalf("concurrent Update() error = %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent results successes=%d conflicts=%d", successes, conflicts)
	}
	current, err := service.Current(ctx)
	if err != nil || current.Revision != 2 {
		t.Fatalf("Current() = %#v, %v", current, err)
	}
}

func TestRuntimePolicyReadRevalidatesGovernanceReadCapability(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	service := NewRuntimePolicyService(harness.ApplicationPool(), &recordingRuntimePolicyAppender{})
	if err := service.Ensure(ctx); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	for _, candidate := range []struct {
		role    string
		allowed bool
	}{
		{role: "owner", allowed: true},
		{role: "admin", allowed: true},
		{role: "operator", allowed: false},
		{role: "auditor", allowed: true},
	} {
		userID, sessionID := seedRuntimePolicyOwner(ctx, t, harness, candidate.role, false)
		policy, err := service.ReadForOwner(ctx, userID.String(), sessionID.String())
		if candidate.allowed && (err != nil || policy != ProtocolRuntimePolicy()) {
			t.Fatalf("%s ReadForOwner() = %#v, %v, want GovernanceRead", candidate.role, policy, err)
		}
		if !candidate.allowed && !errors.Is(err, ErrRuntimePolicyForbidden) {
			t.Fatalf("%s ReadForOwner() error = %v, want forbidden", candidate.role, err)
		}
	}
	ownerID, ownerSessionID := seedRuntimePolicyOwner(ctx, t, harness, "owner", false)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, ownerSessionID); err != nil {
		t.Fatalf("revoke owner session: %v", err)
	}
	if _, err := service.ReadForOwner(ctx, ownerID.String(), ownerSessionID.String()); !errors.Is(err, ErrRuntimePolicyForbidden) {
		t.Fatalf("revoked ReadForOwner() error = %v, want forbidden", err)
	}
}

func TestRuntimePolicyPreviewReadsEligibleRetentionEffectsWithoutDeleting(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	service := NewRuntimePolicyService(harness.ApplicationPool(), &recordingRuntimePolicyAppender{})
	if err := service.Ensure(ctx); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	device, expired := uuid.New(), []byte{1}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1, 'preview fixture', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, device); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	seedRetentionEvidence(ctx, t, harness, device, expired, true, true)
	seedRetentionEvidence(ctx, t, harness, device, []byte{2}, false, false)
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE homebrew_inventory_evidence_payloads SET created_at = '-infinity'::timestamptz WHERE evidence_digest = $1`, expired); err != nil {
		t.Fatalf("make raw evidence eligible: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE homebrew_inventory_observations SET accepted_at = '-infinity'::timestamptz WHERE evidence_digest = $1`, expired); err != nil {
		t.Fatalf("make raw observation eligible: %v", err)
	}
	seedExpiredStatusReport(ctx, t, harness)
	userID, sessionID := seedRuntimePolicyOwner(ctx, t, harness, "auditor", false)
	preview, err := service.PreviewForOwner(ctx, userID.String(), sessionID.String())
	if err != nil || preview.Policy != ProtocolRuntimePolicy() {
		t.Fatalf("PreviewForOwner() = %#v, %v", preview, err)
	}
	var raw *RetentionPreviewItem
	for index := range preview.Items {
		if preview.Items[index].RetentionClass == RawInventoryEvidence {
			raw = &preview.Items[index]
			break
		}
	}
	// One inventory payload and one status report.
	if raw == nil || raw.AffectedCount != 2 || raw.CutoffAt.IsZero() {
		t.Fatalf("raw retention preview = %#v", raw)
	}
	var rows int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM homebrew_inventory_evidence_payloads WHERE evidence_digest = $1`, expired).Scan(&rows); err != nil || rows == 0 {
		t.Fatalf("preview deleted evidence rows=%d err=%v", rows, err)
	}
}

// seedExpiredStatusReport stores one old partial DDM status report that nothing
// names.
func seedExpiredStatusReport(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	tx, err := harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	enrolment := uuid.New()
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{query: `SET LOCAL session_replication_role = replica`},
		{query: `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family, authentication_generation) VALUES ('retention-preview','macOS','26.0','macos','Mac',gen_random_uuid())`},
		{query: `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1,'retention-preview','retention-preview','device','com.example.test','push-magic','aa',true,1,true)`, args: []any{enrolment}},
		{query: `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,received_at) VALUES (gen_random_uuid(),$1,'{"Name":"old"}',sha256('old'::bytea),clock_timestamp()-interval '400 days')`, args: []any{enrolment}},
	} {
		if _, err := tx.Exec(ctx, statement.query, statement.args...); err != nil {
			t.Fatalf("seed status report: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimePolicyPreviewExcludesCatalogueAnchoredObservations(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	service := NewRuntimePolicyService(pool, &recordingRuntimePolicyAppender{})
	if err := service.Ensure(ctx); err != nil {
		t.Fatalf("ensure runtime policy: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE retention_runtime_policy SET history_retention_days = $1 WHERE singleton`, limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays); err != nil {
		t.Fatalf("set fixture history window: %v", err)
	}

	device, baseline := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1, 'preview fixture', 'test', 'active', gen_random_uuid(), statement_timestamp(), 'macos', '/opt/homebrew')`, device); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	var availability, disagreement, superseding, unanchored uuid.UUID
	// Keep observations before the cutoff without reusing a collected_at for this device.
	oldestObservationAt := time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)
	for i, observation := range []*uuid.UUID{&availability, &disagreement, &superseding, &unanchored} {
		digest := []byte{byte(i + 1)} // #nosec G115 -- four fixed fixture observations.
		seedRetentionEvidence(ctx, t, harness, device, digest, true, false)
		observedAt := oldestObservationAt.Add(time.Duration(i) * time.Hour)
		if err := harness.MigrationPool().QueryRow(ctx, `UPDATE homebrew_inventory_observations
			SET collected_at = $3, accepted_at = $3,
			    last_seen_collected_at = $3, last_seen_accepted_at = $3
			WHERE device_id = $1 AND evidence_digest = $2 RETURNING observation_id`, device, digest, observedAt).Scan(observation); err != nil {
			t.Fatalf("age fixture observation: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO catalogue_availability_endpoint_rows (
		device_id, observation_id, package_kind, package_identity, platform, architecture, status, collected_at, accepted_at
	) VALUES ($1, $2, 'formula', 'homebrew/core/example', 'macos', 'arm64', 'no-bottle', $3, $3)`, device, availability, oldestObservationAt); err != nil {
		t.Fatalf("seed catalogue availability: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO catalogue_availability_baseline_snapshots (
		id, generator_format, generated_at, source_as_of, payload_digest, freshness_state, complete
	) VALUES ($1, 'fixture', statement_timestamp(), statement_timestamp(), decode(repeat('01', 32), 'hex'), 'partial', false)`, baseline); err != nil {
		t.Fatalf("seed catalogue baseline: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO catalogue_availability_disagreement_events (
		id, device_id, package_kind, package_identity, platform, architecture, endpoint_observation_id,
		baseline_snapshot_id, endpoint_status, baseline_status, detected_at, superseded_by_inventory_observation_id
	) VALUES (gen_random_uuid(), $1, 'formula', 'homebrew/core/example', 'macos', 'arm64', $2,
		$3, 'no-bottle', 'unknown', statement_timestamp(), $4)`, device, disagreement, baseline, superseding); err != nil {
		t.Fatalf("seed catalogue disagreement: %v", err)
	}

	userID, sessionID := seedRuntimePolicyOwner(ctx, t, harness, "auditor", false)
	preview, err := service.PreviewForOwner(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("read runtime preview: %v", err)
	}
	found := false
	for _, item := range preview.Items {
		if item.RetentionClass == NormalizedInventoryHistory {
			found = true
			if item.AffectedCount != 1 {
				t.Errorf("normalized history preview count = %d, want 1 unanchored observation", item.AffectedCount)
			}
		}
	}
	if !found {
		t.Fatal("normalized history missing from preview")
	}
	var remaining int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM homebrew_inventory_observations WHERE device_id = $1`, device).Scan(&remaining); err != nil || remaining != 4 {
		t.Fatalf("observations after read-only preview = %d, %v; want 4", remaining, err)
	}

	// A superseded disagreement still names its baseline. Only the other
	// obsolete header and its two rows may be previewed and removed.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE catalogue_availability_baseline_snapshots
		SET complete=true, freshness_state='stale', activated_at=$2 WHERE id=$1`, baseline, oldestObservationAt); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO catalogue_availability_baseline_snapshots SELECT gen_random_uuid(),label,d,d,sha256('list'),'stale',true,d
		 FROM (VALUES ('obsolete',now()-interval '4000 days'),('current',now())) v(label,d)`,
		`INSERT INTO catalogue_availability_baseline_rows(snapshot_id,package_kind,package_identity,platform,architecture,status)
		 SELECT id,'formula','test-'||n,'macos','arm64','unknown' FROM catalogue_availability_baseline_snapshots CROSS JOIN generate_series(1,2) n`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	preview, err = service.PreviewForOwner(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatal(err)
	}
	var expected uint64
	for _, item := range preview.Items {
		if item.RetentionClass == RawInventoryEvidence {
			expected = item.AffectedCount
		}
	}
	if expected != 3 {
		t.Fatalf("raw preview = %d, want one header and two rows", expected)
	}
	result, err := NewService(pool, &recordingAppender{}).Run(ctx, RunInput{RunID: uuid.NewString(), Class: RawInventoryEvidence, Policy: testPolicy{window: 24 * time.Hour, batch: 10}})
	if err != nil || result.AffectedCount() != 3 {
		t.Fatalf("pruned %d, want 3: %v", result.AffectedCount(), err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM catalogue_availability_baseline_rows WHERE snapshot_id=$1`, baseline).Scan(&remaining); err != nil || remaining != 2 {
		t.Fatalf("disagreement evidence left = %d, %v", remaining, err)
	}
}

type recordingRuntimePolicyAppender struct {
	mu     sync.Mutex
	events []RuntimePolicyChangedEvent
}

func (appender *recordingRuntimePolicyAppender) AppendRuntimePolicyChanged(_ context.Context, _ pgx.Tx, event RuntimePolicyChangedEvent) error {
	appender.mu.Lock()
	defer appender.mu.Unlock()
	appender.events = append(appender.events, event)
	return nil
}

func (appender *recordingRuntimePolicyAppender) Events() []RuntimePolicyChangedEvent {
	appender.mu.Lock()
	defer appender.mu.Unlock()
	return append([]RuntimePolicyChangedEvent(nil), appender.events...)
}

// seedRuntimePolicyOwner seeds a person signed in through the identity
// provider. The harness must hold the complete schema.
func seedRuntimePolicyOwner(ctx context.Context, t *testing.T, harness *testdb.Harness, role string, fresh bool) (uuid.UUID, uuid.UUID) {
	t.Helper()
	userID, identityID, sessionID := uuid.New(), uuid.New(), uuid.New()
	freshExpression := "clock_timestamp()"
	if !fresh {
		freshExpression = "clock_timestamp() - interval '2 hours'"
	}
	// Separate statements: the sessions trigger needs the user row visible, and
	// an unreferenced data-modifying CTE may run after the main insert.
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed runtime policy owner: %v", err)
	}
	testdb.SeedStartupBoundIdentity(ctx, t, harness.ApplicationPool(), identityID, userID)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, oidc_identity_id, token_digest, csrf_digest, fresh_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, $5, `+freshExpression+`, clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, userID, identityID, runtimePolicyDigest("session", sessionID.String()), runtimePolicyDigest("csrf", sessionID.String())); err != nil {
		t.Fatalf("seed runtime policy session: %v", err)
	}
	return userID, sessionID
}

// bindRuntimeSession sets the identity a session was signed in with. uuid.Nil
// clears it, which leaves a session that carries no authority.
func bindRuntimeSession(ctx context.Context, t *testing.T, harness *testdb.Harness, sessionID, identityID uuid.UUID) {
	t.Helper()
	bound, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id=$2 WHERE id=$1`, sessionID, uuid.NullUUID{UUID: identityID, Valid: identityID != uuid.Nil})
	if err != nil || bound.RowsAffected() != 1 {
		t.Fatalf("bind runtime policy session: %v", err)
	}
}
