package maintenance

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/store/maintenancedb"
)

// configuredParent is a completed configured retention parent: its immutable
// bound policy, and whether it was bound after the ADE refusal execution class
// was installed. A parent bound earlier ran on a binary that could not select
// that class, so its child receipt is validated when present but not required.
type configuredParent struct {
	policy      retentionpolicy.Policy
	requiresADE bool
}

func configuredReceiptBacklog(ctx context.Context, queries *maintenancedb.Queries, row maintenancedb.MaintenanceHealthRowsRow, parentPolicy configuredParent) (bool, error) {
	policy := parentPolicy.policy
	snapshot, classes, err := configuredRetentionSelection(policy)
	if err != nil {
		return false, healthUnavailable(ctx, row.Domain, "configured-retention-selection", "revision", policy.Revision, "error", err)
	}
	parent := uuid.UUID(row.CompletedRunID.Bytes)
	ids := make([]pgtype.UUID, len(classes))
	// expected maps each selectable class to whether its receipt is required.
	expected := make(map[retention.Class]bool, len(classes))
	for i, class := range classes {
		ids[i] = pgUUID(uuid.NewSHA1(parent, []byte(class)))
		expected[class] = class != retention.ADEMinimumRefusals || parentPolicy.requiresADE
	}
	receipts, err := queries.RetentionMaintenanceReceipts(ctx, ids)
	if err != nil {
		return false, healthUnavailable(ctx, row.Domain, "configured-retention-receipts-query", "run_ids", ids, "error", err)
	}
	for _, receipt := range receipts {
		class := retention.Class(receipt.RetentionClass)
		if _, ok := expected[class]; !ok {
			return false, healthUnavailable(ctx, row.Domain, "configured-retention-receipt-class", "actual", receipt.RetentionClass)
		}
		if !samePGUUID(receipt.RunID, pgUUID(uuid.NewSHA1(parent, []byte(class)))) {
			return false, healthUnavailable(ctx, row.Domain, "configured-retention-receipt-run-id", "class", receipt.RetentionClass, "actual", receipt.RunID)
		}
		if !retention.ValidRevisionedPolicyAuthority(policy.Revision, class, snapshot, receipt.PolicyAuthorityRevision, receipt.PolicyAuthorityFingerprint) {
			return false, healthUnavailable(ctx, row.Domain, "configured-retention-receipt-authority", "class", receipt.RetentionClass, "actual_revision", receipt.PolicyAuthorityRevision, "expected_revision", policy.Revision)
		}
		if !validReceiptTime(receipt.CompletedAt, row.ReceiptScheduledAt, row.ReceiptCompletedAt) {
			return false, healthUnavailable(ctx, row.Domain, "configured-retention-receipt-time", "class", receipt.RetentionClass, "receipt_completed_at", receipt.CompletedAt, "run_scheduled_at", row.ReceiptScheduledAt, "run_completed_at", row.ReceiptCompletedAt)
		}
		delete(expected, class)
	}
	for class, required := range expected {
		if required {
			return false, healthUnavailable(ctx, row.Domain, "configured-retention-receipts-missing-class", "class", class, "requires_ade", parentPolicy.requiresADE)
		}
	}
	return undrainedClass(ctx, queries, row, parent, classes, func(class retention.Class) int64 {
		batch, _ := snapshot.BatchSize(class)
		return int64(batch)
	})
}
