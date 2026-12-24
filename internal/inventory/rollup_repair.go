package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
)

const (
	// rollupRepairLockTimeout bounds every lock wait of a repair batch. It is far
	// below PostgreSQL's default deadlock_timeout (one second), so a repair that
	// meets a row an ingest holds gives up before the deadlock detector runs and
	// an ingest is never the transaction chosen to fail.
	rollupRepairLockTimeout = "250ms"
	// rollupRepairRunTimeout bounds one scheduled run, detection scan included.
	rollupRepairRunTimeout = 10 * time.Minute
	// rollupRepairMaxBatches bounds the batches of one run, so a drift the repair
	// cannot remove never keeps a run looping.
	rollupRepairMaxBatches = 100
	// rollupRepairContendedRetry is how soon a run that met an ingest's rows
	// tries again, instead of waiting a whole cadence.
	rollupRepairContendedRetry = time.Minute
	postgresLockNotAvailable   = "55P03"
)

// RollupRepairRunner is the scheduled repair of the package rollups. The
// acceptance transaction maintains them incrementally, so a rollup that ever
// drifts (an interrupted manual change, a defect) would otherwise stay wrong:
// the runner compares them with the aggregate of the current packages and
// rewrites only the packages that differ, in bounded batches.
//
// A repair batch never stalls an ingest. Detection is a plain read. A batch
// locks its rollup rows in key order (creating a placeholder for a missing
// row, so that an ingest recreating it is serialized too), waits at most
// rollupRepairLockTimeout for any lock and yields (the packages are retried by
// the next run) when an ingest holds a row. It recomputes each package absolutely from the committed
// current packages in a statement that starts after the locks are held, so a
// concurrent ingest's committed change is never overwritten with a stale value,
// and an ingest's own relative update lands on the repaired row.
type RollupRepairRunner struct {
	pool      *pgxpool.Pool
	cadence   time.Duration
	batchSize int32
}

// NewRollupRepairRunner returns a runner that repairs on start and then every
// cadence, at most batchSize packages per batch.
func NewRollupRepairRunner(pool *pgxpool.Pool, cadence time.Duration, batchSize int32) *RollupRepairRunner {
	return &RollupRepairRunner{pool: pool, cadence: cadence, batchSize: batchSize}
}

func (runner *RollupRepairRunner) valid() bool {
	return runner != nil && runner.pool != nil && runner.cadence > 0 && runner.batchSize > 0
}

// Run blocks until ctx ends. A failed run is recorded as a failed worker tick
// and retried on the next interval; only invalid configuration returns an error.
func (runner *RollupRepairRunner) Run(ctx context.Context) error {
	if ctx == nil || !runner.valid() {
		return errors.New("inventory rollup repair dependencies are unavailable")
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		tick := obs.StartWorkerTick(ctx, obs.WorkerMaintenance)
		repaired, contended, err := runner.RepairOnce(ctx)
		next := runner.cadence
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return nil
			}
			tick.Failed(obs.WorkerCauseUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "inventory package rollup repair failed; retrying soon")
			next = min(next, rollupRepairContendedRetry)
		case contended:
			tick.Idle()
			next = min(next, rollupRepairContendedRetry)
		case repaired > 0:
			tick.Completed()
			obs.Logger(ctx).WarnContext(ctx, "inventory package rollups had drifted and were repaired", "repaired.rows", repaired)
		default:
			tick.Idle()
		}
		timer.Reset(next)
	}
}

// RepairOnce runs one bounded repair. It returns how many package keys and patch rows it
// repaired and whether it yielded to an ingest before finishing.
func (runner *RollupRepairRunner) RepairOnce(ctx context.Context) (repaired int, contended bool, err error) {
	if ctx == nil || !runner.valid() {
		return 0, false, errors.New("inventory rollup repair dependencies are unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, rollupRepairRunTimeout)
	defer cancel()
	detector := inventorydb.New(runner.pool)
	for batch := range rollupRepairMaxBatches {
		drifted, err := detector.ListDriftedInventoryPackageRollups(ctx, runner.batchSize)
		if err != nil {
			return repaired, false, err
		}
		if len(drifted) == 0 {
			return runner.repairPatchRollups(ctx, repaired, rollupRepairMaxBatches-batch)
		}
		packages := make([]map[string]string, 0, len(drifted))
		for _, key := range drifted {
			packages = append(packages, map[string]string{"kind": key.Kind, "tap_key": key.TapKey, "token": key.Token})
		}
		encoded, err := json.Marshal(packages)
		if err != nil {
			return repaired, false, err
		}
		err = store.WithTx(ctx, runner.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('lock_timeout', $1, true)", rollupRepairLockTimeout); err != nil {
				return err
			}
			return store.RepairInventoryPackageRollups(ctx, tx, encoded, len(drifted))
		})
		var pgErr *pgconn.PgError
		if errors.Is(err, store.ErrInventoryRollupRepairContended) || (errors.As(err, &pgErr) && pgErr.Code == postgresLockNotAvailable) {
			return repaired, true, nil
		}
		if err != nil {
			return repaired, false, err
		}
		repaired += len(drifted)
	}
	return repaired, false, nil
}

// A batch repairs at most batchSize rows in each projection. The comparison
// and write share a snapshot. If an ingest changed the row or recreated a
// missing key first, yield to it and retry with a new snapshot next tick.
func (runner *RollupRepairRunner) repairPatchRollups(ctx context.Context, repaired, batches int) (int, bool, error) {
	for range batches {
		var changed int
		err := store.WithTx(ctx, runner.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('lock_timeout', $1, true)", rollupRepairLockTimeout); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT repair_patch_rollups($1)`, runner.batchSize).Scan(&changed)
		})
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Code {
			case postgresLockNotAvailable, "40001", "23505":
				return repaired, true, nil
			}
		}
		if err != nil {
			return repaired, false, err
		}
		if changed == 0 {
			break
		}
		repaired += changed
	}
	return repaired, false, nil
}
