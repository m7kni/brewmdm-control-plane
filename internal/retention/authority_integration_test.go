package retention

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestRetentionReceiptRejectsUnequalPolicyReuse(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	runID := uuid.NewString()

	if _, err := service.Run(ctx, RunInput{
		RunID:  runID,
		Class:  RawInventoryEvidence,
		Policy: testPolicy{window: time.Hour, batch: 1},
	}); err != nil {
		t.Fatalf("first Run() error = %v", err)
	}
	if _, err := service.Run(ctx, RunInput{
		RunID:  runID,
		Class:  RawInventoryEvidence,
		Policy: testPolicy{window: 2 * time.Hour, batch: 1},
	}); !errors.Is(err, ErrPolicyAuthorityDrift) {
		t.Fatalf("Run() unequal policy error = %v, want authority drift", err)
	}
	var receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM retention_maintenance_receipts WHERE run_id = $1`, runID).Scan(&receipts); err != nil {
		t.Fatalf("count retained receipts: %v", err)
	}
	if receipts != 1 {
		t.Fatalf("retention receipts = %d, want one original authority", receipts)
	}
}

func TestRetentionRunRejectsPolicyUnequalToRevisionedAuthority(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), &recordingAppender{})
	policy := ProtocolRuntimePolicy()
	policy.RawEvidenceRetentionDays++
	batchSize := int(policy.MaintenanceBatchSize) // #nosec G115 -- generated protocol default is a fixed small positive test value.

	if _, err := service.Run(ctx, RunInput{
		RunID:     uuid.NewString(),
		Class:     RawInventoryEvidence,
		Policy:    testPolicy{window: 24 * time.Hour, batch: batchSize},
		Authority: runtimePolicyAuthority(policy),
	}); err == nil {
		t.Fatal("Run() accepted a class policy unequal to its revisioned authority")
	}
}
