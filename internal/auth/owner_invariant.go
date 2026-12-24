package auth

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// AcquireOwnerInvariantLock serializes Owner account and identity reductions.
// Call before authority-row locks and read facts in a fresh Read Committed snapshot.
func AcquireOwnerInvariantLock(ctx context.Context, tx pgx.Tx) error {
	return store.AcquireLocks(ctx, tx, []store.LockKey{{Namespace: bootstrapLockNamespace, Value: bootstrapLockValue}})
}

// CountActiveOwners reads the global count, never a filtered console page.
func CountActiveOwners(ctx context.Context, tx pgx.Tx) (int64, error) {
	var owners int64
	err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role='owner' AND state='active'`).Scan(&owners)
	return owners, err
}
