package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

var ErrLockOrder = errors.New("lock keys are not in strict canonical order")

// LockKey is deliberately domain-neutral in Wave 0. Later domains allocate
// namespaces while retaining this ordering and acquisition mechanism.
type LockKey struct {
	Namespace int32
	Value     int32
}

func AcquireLocks(ctx context.Context, tx pgx.Tx, keys []LockKey) error {
	for index := 1; index < len(keys); index++ {
		previous, current := keys[index-1], keys[index]
		if current.Namespace < previous.Namespace || (current.Namespace == previous.Namespace && current.Value <= previous.Value) {
			return ErrLockOrder
		}
	}
	if tx == nil {
		return errors.New("transaction is required")
	}
	for _, key := range keys {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, $2)", key.Namespace, key.Value); err != nil {
			return fmt.Errorf("acquire transaction lock: %w", err)
		}
	}
	return nil
}

// LockCatalogueAvailabilityReconciliation takes the existing transaction lock
// shared by baseline publication, current inventory projection and erasure.
// Publication can reference a device using a foreign key, so erasure takes
// this lock before attempting the revoked endpoint with NOWAIT. Correlation
// can hold that row while waiting on an active endpoint whose current ingest
// already waits for reconciliation. Both live rollup writers read their
// aggregate in a later READ COMMITTED statement.
func LockCatalogueAvailabilityReconciliation(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.catalogue.availability.reconciliation.v1', 0))`)
	return err
}
