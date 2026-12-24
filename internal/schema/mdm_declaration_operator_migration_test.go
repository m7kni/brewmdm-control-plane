package schema_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// TestMDMDeclarationOperatorMigrationPreservesPriorState exercises the real
// 009 step from its compressed prior-shape snapshot. It keeps a pre-existing
// user, MDM enrolment and audit row while checking the new receipt and event
// constraints, then compares the upgraded catalog with a fresh final install.
func TestMDMDeclarationOperatorMigrationPreservesPriorState(t *testing.T) {
	ctx := context.Background()
	harness := startEmptyParallel(t)
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatalf("load current schema: %v", err)
	}
	stepIndex := -1
	for index, step := range current.Steps {
		if step.ID == "009" {
			stepIndex = index
			break
		}
	}
	if stepIndex < 0 {
		t.Fatal("current schema has no migration 009")
	}
	prior := fpSnapshotSource(t, current, stepIndex)

	fpApply(ctx, t, harness, current)
	freshFingerprint := fpCatalogFingerprint(ctx, t, harness)

	harness.Reset(t)
	fpApply(ctx, t, harness, prior)
	userID, enrolmentID := seedPriorOperatorState(ctx, t, harness)
	fpApply(ctx, t, harness, current)
	if got := fpCatalogFingerprint(ctx, t, harness); !bytes.Equal(got, freshFingerprint) {
		t.Fatalf("upgraded catalog differs from fresh final schema\n got: %x\nwant: %x", got, freshFingerprint)
	}

	var users, devices, enrolments, oldAudit, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM users WHERE id=$1),
			(SELECT count(*) FROM mdm_devices WHERE device_channel_id='migration-operator-device'),
			(SELECT count(*) FROM mdm_enrolments WHERE id=$2),
			(SELECT count(*) FROM audit_events WHERE event_type='foundation.started'),
			(SELECT count(*) FROM mdm_declaration_operator_receipts)`, userID, enrolmentID).Scan(&users, &devices, &enrolments, &oldAudit, &receipts); err != nil {
		t.Fatalf("read preserved state: %v", err)
	}
	if users != 1 || devices != 1 || enrolments != 1 || oldAudit != 1 || receipts != 0 {
		t.Fatalf("preserved state users=%d devices=%d enrolments=%d oldAudit=%d receipts=%d", users, devices, enrolments, oldAudit, receipts)
	}

	declarationID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO mdm_declaration_operator_receipts
		(idempotency_digest, actor_user_id, operation, request_fingerprint, response_status, response_json, created_at)
		VALUES (decode(repeat('11', 32), 'hex'), $1, 'save', decode(repeat('22', 32), 'hex'), 200, convert_to('{"declarationId":"`+declarationID.String()+`","state":"saved"}', 'UTF8'), clock_timestamp())`, userID); err != nil {
		t.Fatalf("insert operator receipt: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data)
		VALUES ('mdm.declaration.assigned', $1, $2, clock_timestamp(), '{"schemaVersion":1,"declarationId":"`+declarationID.String()+`"}'::jsonb)`, userID, enrolmentID); err != nil {
		t.Fatalf("insert operator audit event: %v", err)
	}
}

func seedPriorOperatorState(ctx context.Context, t *testing.T, harness *testdb.Harness) (uuid.UUID, uuid.UUID) {
	t.Helper()
	userID, enrolmentID := uuid.New(), uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, userID); err != nil {
		t.Fatalf("seed operator user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version) VALUES ('migration-operator-device', 'macOS', '26.0')`); err != nil {
		t.Fatalf("seed operator device: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, 'migration-operator-device', 'migration-operator-device', 'device', 'migration-topic', 'migration-magic', 'aa', true, 1)`, enrolmentID); err != nil {
		t.Fatalf("seed operator enrolment: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('foundation.started', clock_timestamp())`); err != nil {
		t.Fatalf("seed prior audit event: %v", err)
	}
	return userID, enrolmentID
}
