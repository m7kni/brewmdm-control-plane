package compliance

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestServiceReadReturnsClosedNotEvaluatedProjection(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	owner := seedComplianceOwner(ctx, t, harness, "owner", "general", "active", "live")
	deviceID := seedComplianceDevice(ctx, t, harness, owner.UserID)

	result, err := NewService(harness.ApplicationPool(), nil).Read(ctx, owner, deviceID)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	want := DeviceCompliance{DeviceID: deviceID, Status: "not-evaluated"}
	if result.DeviceID != want.DeviceID || result.Status != want.Status ||
		result.FirstViolationAt != nil || result.LastViolationAt != nil ||
		result.LatestExecutionID != nil || result.LatestOutcome != nil {
		t.Fatalf("Read() = %#v, want %#v", result, want)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal projection: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("decode projection keys: %v", err)
	}
	for _, prohibited := range []string{"packages", "policy", "inventory", "target", "unexpectedChanges"} {
		if _, ok := fields[prohibited]; ok {
			t.Fatalf("closed compliance projection exposed %q: %s", prohibited, raw)
		}
	}
}

func TestServiceReadProjectsCompliantAndStickyNonCompliantState(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	owner := seedComplianceOwner(ctx, t, harness, "owner", "general", "active", "live")
	service := NewService(harness.ApplicationPool(), nil)

	compliantDevice := seedComplianceDevice(ctx, t, harness, owner.UserID)
	compliantExecution := seedComplianceReport(ctx, t, harness, compliantDevice, "executed-contained")
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_compliance_state (
			device_id, status, latest_execution_id, latest_outcome, updated_at
		) VALUES ($1, 'compliant', $2, 'executed-contained', clock_timestamp())`,
		compliantDevice, compliantExecution); err != nil {
		t.Fatalf("seed compliant state: %v", err)
	}
	compliant, err := service.Read(ctx, owner, compliantDevice)
	if err != nil || compliant.Status != "compliant" ||
		compliant.LatestExecutionID == nil || *compliant.LatestExecutionID != compliantExecution ||
		compliant.LatestOutcome == nil || *compliant.LatestOutcome != "executed-contained" ||
		compliant.FirstViolationAt != nil || compliant.LastViolationAt != nil {
		t.Fatalf("Read(compliant) = %#v, %v", compliant, err)
	}

	nonCompliantDevice := seedComplianceDevice(ctx, t, harness, owner.UserID)
	nonCompliantExecution := seedComplianceReport(ctx, t, harness, nonCompliantDevice, "containment-unknown")
	violationAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_compliance_state (
			device_id, status, first_violation_at, last_violation_at,
			latest_execution_id, latest_outcome, updated_at
		) VALUES ($1, 'non-compliant', $2, $2, $3, 'containment-unknown', $2)`,
		nonCompliantDevice, violationAt, nonCompliantExecution); err != nil {
		t.Fatalf("seed non-compliant state: %v", err)
	}
	nonCompliant, err := service.Read(ctx, owner, nonCompliantDevice)
	if err != nil || nonCompliant.Status != "non-compliant" ||
		nonCompliant.FirstViolationAt == nil || !nonCompliant.FirstViolationAt.Equal(violationAt) ||
		nonCompliant.LastViolationAt == nil || !nonCompliant.LastViolationAt.Equal(violationAt) ||
		nonCompliant.LatestExecutionID == nil || *nonCompliant.LatestExecutionID != nonCompliantExecution ||
		nonCompliant.LatestOutcome == nil || *nonCompliant.LatestOutcome != "containment-unknown" {
		t.Fatalf("Read(non-compliant) = %#v, %v", nonCompliant, err)
	}
}

func TestReadIdentifiesTheBreachAfterALaterContainedRun(t *testing.T) {
	t.Parallel()
	h := startComplianceSchema(t)
	ctx := t.Context()
	owner := seedComplianceOwner(ctx, t, h, "owner", "general", "active", "live")
	pool := h.ApplicationPool()
	device := seedComplianceDevice(ctx, t, h, owner.UserID)
	breach := seedComplianceReport(ctx, t, h, device, "containment-breach")
	contained := seedComplianceReport(ctx, t, h, device, "executed-contained")
	if _, err := pool.Exec(ctx, `
		INSERT INTO device_homebrew_compliance_state(
			device_id, status, first_violation_at, last_violation_at, latest_execution_id, latest_outcome, updated_at
		)
		SELECT $1, 'non-compliant', breach.accepted_at, breach.accepted_at, clean.execution_id, clean.outcome, clean.accepted_at
		FROM homebrew_containment_reports breach JOIN homebrew_containment_reports clean USING (device_id)
		WHERE breach.device_id=$1 AND breach.execution_id=$2 AND clean.execution_id=$3`, device, breach, contained); err != nil {
		t.Fatal(err)
	}
	result, err := NewService(pool, nil).Read(ctx, owner, device)
	if err != nil || result.Status != "non-compliant" || result.LatestExecutionID == nil || *result.LatestExecutionID != contained {
		t.Fatalf("latest contained run and sticky status were not retained: %v", err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var projected struct {
		LatestViolation *struct {
			ExecutionID string `json:"executionId"`
			Outcome     string `json:"outcome"`
		} `json:"latestViolation"`
	}
	if err := json.Unmarshal(raw, &projected); err != nil {
		t.Fatal(err)
	}
	if projected.LatestViolation == nil || projected.LatestViolation.ExecutionID != breach || projected.LatestViolation.Outcome != "containment-breach" {
		t.Fatal("Homebrew compliance did not identify the breach that keeps the device non-compliant")
	}
}

func TestServiceReadRevalidatesOwnerAuthorityAndDeviceExistence(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), nil)
	approverID := uuid.NewString()
	deviceID := seedComplianceDevice(ctx, t, harness, approverID)

	for _, candidate := range []struct {
		name    string
		session auth.Session
	}{
		{name: "recovery", session: seedComplianceOwner(ctx, t, harness, "owner", "recovery", "active", "live")},
		{name: "revoked", session: seedComplianceOwner(ctx, t, harness, "owner", "general", "active", "revoked")},
		{name: "idle expired", session: seedComplianceOwner(ctx, t, harness, "owner", "general", "active", "idle-expired")},
		{name: "absolute expired", session: seedComplianceOwner(ctx, t, harness, "owner", "general", "active", "absolute-expired")},
		{name: "inactive", session: seedComplianceOwner(ctx, t, harness, "owner", "general", "disabled", "live")},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			if _, err := service.Read(ctx, candidate.session, deviceID); !errors.Is(err, ErrForbidden) {
				t.Fatalf("Read() error = %v, want forbidden", err)
			}
		})
	}

	for _, role := range []string{"owner", "admin", "operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			session := seedComplianceOwner(ctx, t, harness, role, "general", "active", "live")
			if _, err := service.Read(ctx, session, deviceID); err != nil {
				t.Fatalf("Read() error = %v, want authorized FleetRead role", err)
			}
		})
	}

	owner := seedComplianceOwner(ctx, t, harness, "owner", "general", "active", "live")
	if _, err := service.Read(ctx, owner, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Read(unknown device) error = %v, want not found", err)
	}
}

func seedComplianceOwner(ctx context.Context, t *testing.T, harness *testdb.Harness, role, scope, state, lifetime string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx,
		`WITH person AS (INSERT INTO users(id,state) VALUES ($1,$3) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role, state); err != nil {
		t.Fatalf("seed compliance owner: %v", err)
	}
	tokenDigest := sha256.Sum256([]byte("compliance-owner-token-" + sessionID))
	csrfDigest := sha256.Sum256([]byte("compliance-owner-csrf-" + sessionID))
	idleExpiresAt, absoluteExpiresAt := "infinity", "infinity"
	switch lifetime {
	case "idle-expired":
		idleExpiresAt = "-infinity"
	case "absolute-expired":
		idleExpiresAt, absoluteExpiresAt = "-infinity", "-infinity"
	}
	var revokedAt any
	if lifetime == "revoked" {
		revokedAt = time.Now().UTC()
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO sessions (
			id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at,
			idle_expires_at, absolute_expires_at, revoked_at
		) VALUES ($1, $2, $3, $4, $5, clock_timestamp(), clock_timestamp(),
			$6::timestamptz, $7::timestamptz, $8)`,
		sessionID, userID, scope, tokenDigest[:], csrfDigest[:], idleExpiresAt, absoluteExpiresAt, revokedAt); err != nil {
		t.Fatalf("seed compliance session: %v", err)
	}
	if scope == "general" {
		testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	}
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.SessionScope(scope)}
}

func seedComplianceDevice(ctx context.Context, t *testing.T, harness *testdb.Harness, approverID string) string {
	t.Helper()
	deviceID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1::uuid, 'Compliance read endpoint ' || $1::uuid::text, 'test', 'active', $2, clock_timestamp(), 'macos', '/opt/homebrew')`, deviceID, approverID); err != nil {
		t.Fatalf("seed compliance device: %v", err)
	}
	return deviceID
}

func seedComplianceReport(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, outcome string) string {
	t.Helper()
	executionID := uuid.NewString()
	requestDigest := sha256.Sum256([]byte("compliance-report-" + executionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_containment_reports (
			device_id, execution_id, request_digest, operation, target_kind, target_identity,
			effective_revision, authenticated_envelope_digest, plan_digest, pre_state_digest,
			post_state_digest, outcome, compliance_status, accepted_at
		) VALUES ($1, $2, $3, 'install', 'formula', 'homebrew/core/git', 1,
			'envelope', 'plan', 'pre', 'post', $4,
			CASE WHEN $4 IN ('containment-breach', 'containment-unknown') THEN 'non-compliant' ELSE 'compliant' END,
			clock_timestamp())`, deviceID, executionID, requestDigest[:], outcome); err != nil {
		t.Fatalf("seed compliance report: %v", err)
	}
	return executionID
}
