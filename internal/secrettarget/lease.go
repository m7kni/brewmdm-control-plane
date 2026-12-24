package secrettarget

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// LockGroupWriter serialises protected target admission with graph and roster
// writers. Acquire it before group row locks and before reading any affected
// roster, and hold it through commit. A missing lease row is an error.
func LockGroupWriter(ctx context.Context, tx pgx.Tx) error {
	var singleton bool
	return tx.QueryRow(ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE`).Scan(&singleton)
}

// LockGroupDelivery holds protected target selection stable through commit.
// Call from a read-write, read-committed transaction in a statement before
// selecting the target and roster, so any writer waited on is visible.
func LockGroupDelivery(ctx context.Context, tx pgx.Tx) error {
	var singleton bool
	return tx.QueryRow(ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR SHARE`).Scan(&singleton)
}

// GroupEligible reads the current published roster, not the saved rule.
// Callers admitting or delivering a protected target must already hold its lease.
func GroupEligible(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) (bool, error) {
	var eligible bool
	err := tx.QueryRow(ctx, `SELECT r.protected_target_eligible FROM device_groups g
		JOIN device_group_revisions r ON r.group_id=g.id AND r.revision=g.current_revision
		WHERE g.id=$1`, groupID).Scan(&eligible)
	return eligible, err
}
