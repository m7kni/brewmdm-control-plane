package compliance

import (
	"context"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestComplianceSchemaKeepsEvidenceImmutableAndVocabularyClosed(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	deviceID := uuid.NewString()
	executionID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1::uuid, 'Compliance schema endpoint ' || $1::uuid::text, 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, deviceID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_containment_reports (
			device_id, execution_id, request_digest, operation, target_kind, target_identity,
			effective_revision, authenticated_envelope_digest, plan_digest, pre_state_digest,
			post_state_digest, outcome, compliance_status, accepted_at
		) VALUES ($1, $2, $3, 'install', 'formula', 'homebrew/core/git',
			1, 'envelope', 'plan', 'pre', 'post', 'containment-breach', 'non-compliant', clock_timestamp())`,
		deviceID, executionID, make([]byte, 32)); err != nil {
		t.Fatalf("insert valid containment report: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_containment_unexpected_changes (
			device_id, execution_id, kind, identity, change_kind, admission
		) VALUES ($1, $2, 'formula', 'homebrew/core/openssl@3', 'added', 'denied')`,
		deviceID, executionID); err != nil {
		t.Fatalf("insert valid containment change: %v", err)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE homebrew_containment_reports SET target_identity = 'forbidden' WHERE device_id = $1`,
		deviceID); err == nil {
		t.Fatal("application role mutated immutable containment evidence")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_containment_unexpected_changes (
			device_id, execution_id, kind, identity, change_kind, admission
		) VALUES ($1, $2, 'formula', 'homebrew/core/curl', 'invented', 'denied')`,
		deviceID, executionID); err == nil {
		t.Fatal("database accepted an open containment change vocabulary")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_containment_unexpected_changes (
			device_id, execution_id, kind, identity, change_kind, admission
		) VALUES ($1, $2, 'formula', 'homebrew/core/openssl@3', 'removed', 'admitted')`,
		deviceID, executionID); err == nil {
		t.Fatal("database accepted contradictory changes for one typed reference")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_containment_reports (
			device_id, execution_id, request_digest, operation, target_kind, target_identity,
			effective_revision, authenticated_envelope_digest, plan_digest, pre_state_digest,
			post_state_digest, outcome, compliance_status, accepted_at
		) VALUES ($1, $2, $3, 'install', 'formula', 'homebrew/core/git', 1,
			'envelope', 'plan', 'pre', 'post', 'containment-unknown', 'compliant', clock_timestamp())`,
		deviceID, uuid.NewString(), make([]byte, 32)); err == nil {
		t.Fatal("database accepted a compliant violation receipt")
	}
}

func startComplianceSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load compliance schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
