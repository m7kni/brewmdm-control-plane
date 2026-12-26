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
	err := tx.QueryRow(ctx, `SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id
WHERE a.role='owner' AND u.state='active' AND u.removed_at IS NULL AND NOT a.limited
 AND NOT EXISTS (SELECT FROM access_assignments other WHERE other.user_id=a.user_id AND other.id<>a.id)`).Scan(&owners)
	return owners, err
}
