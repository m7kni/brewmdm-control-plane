package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
)

// ErrInventoryRollupRepairContended means a live row vanished between creating
// its placeholder and locking it. The caller must roll back the transaction.
var ErrInventoryRollupRepairContended = errors.New("inventory rollup repair lost a live row to a concurrent writer")

// RepairInventoryPackageRollups locks both live rows for the given distinct
// package keys in the existing repair order, then recomputes them using a
// fresh READ COMMITTED statement. It never writes inventory or export history.
// The caller supplies the JSON key array and its length, and owns commit/rollback.
func RepairInventoryPackageRollups(ctx context.Context, tx pgx.Tx, keys []byte, count int) error {
	queries := inventorydb.New(tx)
	// A missing row has nothing to lock. The placeholders and the recompute
	// commit together, so a placeholder can never reach a live read.
	if err := queries.EnsureInventoryPackageRollupRowsForRepair(ctx, keys); err != nil {
		return err
	}
	if err := queries.EnsureInventoryPackageInstallationRollupRowsForRepair(ctx, keys); err != nil {
		return err
	}
	counts, err := queries.LockInventoryPackageRollupsForRepair(ctx, keys)
	if err != nil {
		return err
	}
	classifications, err := queries.LockInventoryPackageInstallationRollupsForRepair(ctx, keys)
	if err != nil {
		return err
	}
	if len(counts) != count || len(classifications) != count {
		return ErrInventoryRollupRepairContended
	}
	return queries.RepairInventoryPackageRollups(ctx, keys)
}
