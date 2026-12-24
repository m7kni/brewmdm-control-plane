package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// #1550 AC4: routine authority keeps working 30 minutes after sign-in; a
// step-up check refuses, marks the request step-up-required, and succeeds once
// the proof of the same session has moved to now.
func TestRoutineAuthorityOutlivesTheStepUpWindowAndAFreshProofRestoresIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthSchema(t)
	userID, sessionID := seedSignedInSession(ctx, t, harness, "owner")
	ageSessionProof(ctx, t, harness, sessionID, "30 minutes")

	for _, capability := range []authz.Capability{authz.OperationsCreate, authz.PolicyActivate, authz.EndpointSecretsManage} {
		if err := inStepUpTx(ctx, t, harness, func(ctx context.Context, tx pgx.Tx) error {
			return RequireRoutineSessionCapability(ctx, tx, userID, sessionID, databaseNowForTest(ctx, t, tx), capability)
		}); err != nil {
			t.Fatalf("RequireRoutineSessionCapability(%s) 30 minutes after sign-in = %v, want allowed", capability, err)
		}
	}
	if err := inStepUpTx(ctx, t, harness, func(ctx context.Context, tx pgx.Tx) error {
		return RequireNativeOwnerSession(ctx, tx, userID, sessionID, databaseNowForTest(ctx, t, tx))
	}); err != nil {
		t.Fatalf("RequireNativeOwnerSession 30 minutes after sign-in = %v, want allowed", err)
	}
	if err := inStepUpTx(ctx, t, harness, func(ctx context.Context, tx pgx.Tx) error {
		_, err := RequireRoutineEnrollmentSessionCapability(ctx, tx, userID, sessionID, authz.ApproveDeviceEnrollment)
		return err
	}); err != nil {
		t.Fatalf("RequireRoutineEnrollmentSessionCapability 30 minutes after sign-in = %v, want allowed", err)
	}

	stepUpChecks := map[string]func(context.Context, pgx.Tx) error{
		"capability": func(ctx context.Context, tx pgx.Tx) error {
			return RequireFreshSessionCapability(ctx, tx, userID, sessionID, databaseNowForTest(ctx, t, tx), authz.DeviceDestructive)
		},
		"native Owner": func(ctx context.Context, tx pgx.Tx) error {
			return RequireFreshNativeOwnerSession(ctx, tx, userID, sessionID, databaseNowForTest(ctx, t, tx))
		},
		"enrolment revocation": func(ctx context.Context, tx pgx.Tx) error {
			_, err := RequireFreshEnrollmentSessionCapability(ctx, tx, userID, sessionID, authz.DeviceRevoke)
			return err
		},
	}
	for name, check := range stepUpChecks {
		signal := WithStepUpSignal(ctx)
		if err := inStepUpTx(signal, t, harness, check); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("%s step-up 30 minutes after sign-in = %v, want refusal", name, err)
		}
		if !StepUpRequired(signal) {
			t.Fatalf("%s step-up refusal did not mark the request step-up-required", name)
		}
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() WHERE id = $1`, sessionID); err != nil {
		t.Fatal(err)
	}
	for name, check := range stepUpChecks {
		signal := WithStepUpSignal(ctx)
		if err := inStepUpTx(signal, t, harness, check); err != nil {
			t.Fatalf("%s step-up after the in-place step-up = %v, want allowed", name, err)
		}
		if StepUpRequired(signal) {
			t.Fatalf("%s step-up marked an allowed request", name)
		}
	}
}

// A refusal that is not about the window never asks for a step-up.
func TestStepUpIsNotRequestedForAnUnheldCapability(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthSchema(t)
	userID, sessionID := seedSignedInSession(ctx, t, harness, "auditor")
	ageSessionProof(ctx, t, harness, sessionID, "30 minutes")
	signal := WithStepUpSignal(ctx)
	if err := inStepUpTx(signal, t, harness, func(ctx context.Context, tx pgx.Tx) error {
		return RequireFreshSessionCapability(ctx, tx, userID, sessionID, databaseNowForTest(ctx, t, tx), authz.DeviceDestructive)
	}); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("Auditor device.destructive = %v, want refusal", err)
	}
	if StepUpRequired(signal) {
		t.Fatal("a refusal for an unheld capability was marked step-up-required")
	}
	if err := inStepUpTx(signal, t, harness, func(ctx context.Context, tx pgx.Tx) error {
		return RequireRoutineSessionCapability(ctx, tx, userID, sessionID, databaseNowForTest(ctx, t, tx), authz.OperationsCreate)
	}); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("Auditor routine operations.create = %v, want refusal: routine keeps the capability check", err)
	}
}

// An SSO (OIDC) session steps up through its identity provider (#1550 AC6),
// so an aged-proof refusal on it is marked step-up-required, on the
// general check and on the capability path.
func TestAgedSSOSessionRefusalIsMarkedForIdentityProviderStepUp(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthSchema(t)
	userID, sessionID := seedSignedInSession(ctx, t, harness, "owner")
	ageSessionProof(ctx, t, harness, sessionID, "30 minutes")
	signal := WithStepUpSignal(ctx)
	if err := inStepUpTx(signal, t, harness, func(ctx context.Context, tx pgx.Tx) error {
		return RequireFreshGeneralSession(ctx, tx, userID, sessionID, databaseNowForTest(ctx, t, tx))
	}); err == nil {
		t.Fatal("a fresh session check on an aged SSO session was allowed")
	}
	if !StepUpRequired(signal) {
		t.Fatal("aged SSO session refusal was not marked step-up-required")
	}
	// The capability path marks the same way.
	capability := WithStepUpSignal(ctx)
	if err := inStepUpTx(capability, t, harness, func(ctx context.Context, tx pgx.Tx) error {
		return RequireFreshSessionCapability(ctx, tx, userID, sessionID, databaseNowForTest(ctx, t, tx), authz.ApproveDeviceEnrollment)
	}); err == nil || !StepUpRequired(capability) {
		t.Fatalf("aged SSO capability check = %v, marked=%t; want a marked refusal", err, StepUpRequired(capability))
	}
}

func ageSessionProof(ctx context.Context, t *testing.T, harness *testdb.Harness, sessionID uuid.UUID, age string) {
	t.Helper()
	tag, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions
SET fresh_at = clock_timestamp() - $2::interval, created_at = clock_timestamp() - $2::interval,
    last_seen_at = clock_timestamp(), idle_expires_at = clock_timestamp() + interval '10 minutes',
    absolute_expires_at = clock_timestamp() + interval '8 hours'
WHERE id = $1`, sessionID, age)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("age session proof: rows=%d err=%v", tag.RowsAffected(), err)
	}
}

func inStepUpTx(ctx context.Context, t *testing.T, harness *testdb.Harness, check func(context.Context, pgx.Tx) error) error {
	t.Helper()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	return check(ctx, tx)
}

func databaseNowForTest(ctx context.Context, t *testing.T, tx pgx.Tx) time.Time {
	t.Helper()
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now.UTC()
}
