package report

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestPostgreSQLGeneratorGeneratesEveryReportFromSeededState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	seedReportState(ctx, t, harness)
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	generatedAt := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	input := func(kind Type) Inputs {
		return Inputs{Type: kind, Window: Window{Start: generatedAt.Add(-time.Hour), End: generatedAt.Add(time.Hour)}, GeneratedAt: generatedAt}
	}

	for _, kind := range []Type{CompliancePosture, SoftwareInventory, PolicyViolations, OperationOutcomes, EndpointUpdateVariants} {
		t.Run(string(kind), func(t *testing.T) {
			document, err := generator.Generate(ctx, input(kind))
			if err != nil {
				t.Fatalf("Generate(%s): %v", kind, err)
			}
			if document.Type != kind || len(document.Rows) == 0 {
				t.Fatalf("document = %#v", document)
			}
			if !document.Availability.Complete || document.Availability.RetentionHorizon == nil {
				t.Fatalf("availability = %#v", document.Availability)
			}
		})
	}

	compliance, err := generator.Generate(ctx, input(CompliancePosture))
	if err != nil {
		t.Fatal(err)
	}
	if !hasRow(compliance.Rows, "summary", "compliant", int64(1), "nonCompliant", int64(1), "unknown", int64(1)) {
		t.Fatalf("compliance rows = %#v", compliance.Rows)
	}
	if !hasRow(compliance.Rows, "non-compliant-reason", "reason", "containment-breach", "deviceCount", int64(1)) {
		t.Fatalf("compliance reason rows = %#v", compliance.Rows)
	}

	inventory, err := generator.Generate(ctx, input(SoftwareInventory))
	if err != nil {
		t.Fatal(err)
	}
	if !hasRow(inventory.Rows, "package-version", "package", "homebrew/core/bad", "permitted", false) {
		t.Fatalf("inventory rows = %#v", inventory.Rows)
	}

	violations, err := generator.Generate(ctx, input(PolicyViolations))
	if err != nil {
		t.Fatal(err)
	}
	if !hasRow(violations.Rows, "required-absent", "package", "homebrew/core/required") || !hasRow(violations.Rows, "present-not-allowed", "package", "homebrew/core/bad") {
		t.Fatalf("violation rows = %#v", violations.Rows)
	}

	operations, err := generator.Generate(ctx, input(OperationOutcomes))
	if err != nil {
		t.Fatal(err)
	}
	if !hasRow(operations.Rows, "package-outcome", "package", "homebrew/core/git", "outcome", "succeeded", "operationCount", int64(1), "rate", float64(1)) {
		t.Fatalf("operation rows = %#v", operations.Rows)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		SELECT gen_random_uuid(),'Linux lab','production','active',created_at,enrollment_approving_owner_user_id,'linux','/home/linuxbrew/.linuxbrew'
		FROM managed_endpoints WHERE name='device-a'`); err != nil {
		t.Fatal(err)
	}
	variants, err := generator.Generate(ctx, input(EndpointUpdateVariants))
	if err != nil {
		t.Fatal(err)
	}
	if hasRow(variants.Rows, "endpoint-update-variant", "deviceName", "Linux lab") {
		t.Error("Linux was included in the Mac update variant report")
	}
	if !hasRow(variants.Rows, "endpoint-update-variant", "deviceName", "device-a", "endpointUpdateVariant", "test") {
		t.Fatalf("endpoint update variant rows = %#v", variants.Rows)
	}
}

func TestPostgreSQLGeneratorIsDeterministicAndDeclaresRetentionClipping(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	seedReportState(ctx, t, harness)
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	generatedAt := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	input := Inputs{Type: CompliancePosture, Window: Window{Start: generatedAt.Add(-31 * 24 * time.Hour), End: generatedAt.Add(time.Hour)}, GeneratedAt: generatedAt}
	first, err := generator.Generate(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := generator.Generate(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	firstJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstJSON) != string(secondJSON) {
		t.Fatalf("identical inputs produced distinct documents:\n%s\n%s", firstJSON, secondJSON)
	}
	if first.Availability.Complete || first.Availability.Notice == "" || first.Availability.RetentionHorizon == nil {
		t.Fatalf("clipped availability = %#v", first.Availability)
	}
}

// A correlated agent that has never checked in belongs in unknown, not in
// the measured pass count, even though it has a creation-time last_seen_at.
func TestReportsOnlyTotalsCountNeverSeenCorrelatedMacAsUnknown(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startReportSchema(t).ApplicationPool()
	owner, endpoint, enrolment := uuid.New(), uuid.New(), uuid.New()
	channel := "report-totals-" + enrolment.String()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	exec(`INSERT INTO retention_runtime_policy (singleton, raw_evidence_retention_days, history_retention_days, maintenance_cadence_seconds, maintenance_batch_size, revision, updated_at)
		VALUES (true,1,30,1,1,1,$1)`, now)
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
	exec(`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES ($1,'test-agent','test','active',$2,$3,'macos','/opt/homebrew')`, endpoint, owner, now)
	exec(`INSERT INTO mdm_devices (device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
		VALUES ($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)
		VALUES ($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, enrolment, channel)
	exec(`INSERT INTO mdm_agent_device_correlations (id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES (gen_random_uuid(),$1,$2,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, channel, endpoint)
	var unreported bool
	if err := pool.QueryRow(ctx, `SELECT first_authoritative_activity_at IS NULL FROM managed_endpoints WHERE id=$1`, endpoint).Scan(&unreported); err != nil || !unreported {
		t.Fatalf("fixture must have no authoritative activity: unreported=%t, err=%v", unreported, err)
	}
	generator, err := NewPostgreSQLGenerator(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := generator.Generate(ctx, Inputs{Type: CompliancePosture, Window: Window{Start: now.Add(-time.Hour), End: now}, GeneratedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRow(doc.Rows, "posture-rule", "rule", "agent-reporting", "compliant", int64(0), "nonCompliant", int64(0), "unknown", int64(1)) {
		t.Fatalf("agent-reporting totals did not count the never-seen agent as unknown: %+v", doc.Rows)
	}
}

func startReportSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedReportState(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	db := harness.ApplicationPool()
	fixed := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	if _, err := db.Exec(ctx, `INSERT INTO retention_runtime_policy (singleton, raw_evidence_retention_days, history_retention_days, maintenance_cadence_seconds, maintenance_batch_size, revision, updated_at) VALUES (true, 1, 30, 1, 1, 1, $1)`, fixed); err != nil {
		t.Fatal(err)
	}
	owner := uuid.New()
	if _, err := db.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner, fixed); err != nil {
		t.Fatal(err)
	}
	devices := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	for index, device := range devices {
		if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', $3, $4, 'macos', '/opt/homebrew')`, device, "device-"+string(rune('a'+index)), fixed, owner); err != nil {
			t.Fatal(err)
		}
	}
	first, second := devices[0], devices[1]
	seedInventoryPackage(ctx, t, db, first, "git", "1.0", fixed)
	seedInventoryPackage(ctx, t, db, first, "bad", "2.0", fixed.Add(time.Second))
	seedInventoryPackage(ctx, t, db, second, "git", "1.0", fixed)
	seedCompliance(ctx, t, db, first, "compliant", "executed-contained", fixed)
	seedCompliance(ctx, t, db, second, "non-compliant", "containment-breach", fixed)
	seedPolicy(ctx, t, db, owner, fixed)
	seedOperation(ctx, t, db, first, owner, fixed)
}

func seedInventoryPackage(ctx context.Context, t *testing.T, db *pgxpool.Pool, device uuid.UUID, token, version string, at time.Time) {
	t.Helper()
	observation, digest := uuid.New(), sha256.Sum256([]byte(device.String()+token))
	_, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, device, digest[:], at)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome) VALUES ($1, $2, $3, $3, $3, $3, 'test', 'test', $4, $5, true, 'baseline')`, device, observation, at, "hash-"+token, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts) VALUES ($1, 'formula', 'homebrew/core', $2, $3, $4, jsonb_build_object('linkedVersion', $5::text))`, device, token, observation, at, version)
	if err != nil {
		t.Fatal(err)
	}
}

func seedCompliance(ctx context.Context, t *testing.T, db *pgxpool.Pool, device uuid.UUID, status, outcome string, at time.Time) {
	t.Helper()
	execution, digest := uuid.New(), sha256.Sum256([]byte(device.String()+status))
	_, err := db.Exec(ctx, `INSERT INTO homebrew_containment_reports (device_id, execution_id, request_digest, operation, target_kind, target_identity, effective_revision, authenticated_envelope_digest, plan_digest, pre_state_digest, outcome, compliance_status, accepted_at) VALUES ($1, $2, $3, 'install', 'formula', 'homebrew/core/git', 1, 'envelope', 'plan', 'pre', $4, $5, $6)`, device, execution, digest[:], outcome, status, at)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(ctx, `INSERT INTO device_homebrew_compliance_state (device_id, status, first_violation_at, last_violation_at, latest_execution_id, latest_outcome, updated_at) VALUES ($1, $2, CASE WHEN $2 = 'non-compliant' THEN $3::timestamptz ELSE NULL END, CASE WHEN $2 = 'non-compliant' THEN $3::timestamptz ELSE NULL END, $4, $5, $3::timestamptz)`, device, status, at, execution, outcome)
	if err != nil {
		t.Fatal(err)
	}
}

func seedPolicy(ctx context.Context, t *testing.T, db *pgxpool.Pool, owner uuid.UUID, at time.Time) {
	t.Helper()
	var instance uuid.UUID
	if err := db.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO policy_signing_roots (epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at) VALUES (1, $1, $2, $3, 1, $4, $5, $6, 'active', $7)`, instance, make([]byte, 65), make([]byte, 32), make([]byte, 12), make([]byte, 32), make([]byte, 16), at); err != nil {
		t.Fatal(err)
	}
	// Inventory reports homebrew/homebrew-core as homebrew/core.
	payload := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/homebrew-core/git", "homebrew/homebrew-core/required"}, Required: []string{"homebrew/homebrew-core/required"}, Prohibited: []string{"homebrew/homebrew-core/bad"}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	if _, err := db.Exec(ctx, `INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest) VALUES ($1, 1, $2, $3, 1, $4, $5)`, uuid.New(), owner, at, canonical, digest[:]); err != nil {
		t.Fatal(err)
	}
}

func seedOperation(ctx context.Context, t *testing.T, db *pgxpool.Pool, device, owner uuid.UUID, at time.Time) {
	t.Helper()
	key, operation := uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', $4)`, key, device, []byte("test-key"), at); err != nil {
		t.Fatal(err)
	}
	digest, requestDigest := sha256.Sum256([]byte(operation.String())), sha256.Sum256([]byte("request"))
	if _, err := db.Exec(ctx, `INSERT INTO operations (id, creator_kind, creator_user_id, command_kind, package_kind, package_identity, target_snapshot_digest, target_snapshot_json, request_digest, request_json, protocol_version, created_at, expires_at) VALUES ($1, 'console-user', $2, 'homebrew-install', 'formula', 'homebrew/core/git', $3, $4, $5, $4, 1, $6, $7)`, operation, owner, digest[:], []byte("{}"), requestDigest[:], at, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO operation_targets (operation_id, endpoint_id, active_key_id, active_key_fingerprint, authority_version, policy_effective_revision, policy_envelope_digest, state, next_eligible_at, created_at, terminal_at, terminal_disposition) VALUES ($1, $2, $3, $4, 1, 1, $4, 'succeeded', $5, $5, $5, 'complete')`, operation, device, key, digest[:], at); err != nil {
		t.Fatal(err)
	}
}

func hasRow(rows []Row, kind string, pairs ...any) bool {
	for _, row := range rows {
		if row["kind"] != kind {
			continue
		}
		matched := true
		for len(pairs) > 0 {
			pair := pairs[:2]
			if row[pair[0].(string)] != pair[1] {
				matched = false
				break
			}
			pairs = pairs[2:]
		}
		if matched {
			return true
		}
	}
	return false
}

// The compliance posture report carries each Homebrew health rule's results
// from the device posture verdict, a missing fact counted as unknown.
func TestCompliancePostureReportCarriesHomebrewRuleResults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	seedReportState(ctx, t, harness)
	var agent uuid.UUID
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE status='active' ORDER BY id LIMIT 1`).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	channel := "homebrew-health"
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','27.0','macos','Mac',gen_random_uuid())`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,topic,push_magic,token_hex,token_update_tally,last_seen_at) VALUES (gen_random_uuid(),$1,$1,'device',true,false,'topic','magic','aa',1,clock_timestamp())`, []any{channel}},
		{`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES (gen_random_uuid(),$1,$2,'verified','verified','{}'::jsonb,decode(repeat('ab',32),'hex'),clock_timestamp())`, []any{channel, agent}},
		{`UPDATE managed_endpoints SET last_seen_at=seen.at, first_authoritative_activity_at=seen.at
			FROM (SELECT clock_timestamp()-interval '8 days' AS at) seen WHERE id=$1`, []any{agent}},
	} {
		if _, err := harness.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	// A second Mac has no agent at all.
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ('no-agent','macOS','27.0','macos','Mac',gen_random_uuid())`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,topic,push_magic,token_hex,token_update_tally,last_seen_at) VALUES (gen_random_uuid(),'no-agent','no-agent','device',true,false,'topic','magic','aa',1,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	generatedAt := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	document, err := generator.Generate(ctx, Inputs{Type: CompliancePosture, Window: Window{Start: generatedAt.Add(-time.Hour), End: generatedAt.Add(time.Hour)}, GeneratedAt: generatedAt})
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, item := range document.Rows {
		if item["kind"] == "posture-rule" {
			rules = append(rules, item["rule"].(string))
		}
	}
	if !slices.Equal(rules, []string{"agent-reporting", "homebrew-policy-conformance", "critical-vulnerabilities", "homebrew-current"}) {
		t.Fatalf("posture rules = %v", rules)
	}
	if !hasRow(document.Rows, "posture-rule", "rule", "agent-reporting", "compliant", int64(0), "nonCompliant", int64(1), "stale", int64(0), "unknown", int64(1), "excepted", int64(0), "switchedOff", int64(0)) {
		t.Fatalf("agent-reporting row missing: %#v", document.Rows)
	}
	if !hasRow(document.Rows, "posture-rule", "rule", "homebrew-current", "unknown", int64(0), "switchedOff", int64(2)) {
		t.Fatalf("homebrew-current does not ship off: %#v", document.Rows)
	}
	for _, rule := range rules[1:] {
		if !hasRow(document.Rows, "posture-rule", "rule", rule, "compliant", int64(0), "nonCompliant", int64(0)) {
			t.Fatalf("%s row: %#v", rule, document.Rows)
		}
	}
}
