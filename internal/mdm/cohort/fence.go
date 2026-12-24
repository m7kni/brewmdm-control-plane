package cohort

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const retentionKey = "brewmdm.cohort-source-retention/v1"

// movedSinceSnapshotSQL asks whether another transaction recorded a movement
// the preview snapshot cannot see. A transaction is invisible to a snapshot
// exactly when its id is at or above xmax or in the in-progress list. Each branch
// is a plain comparison on writer_xid so the ledger index serves it while the
// source locks are held. Never compare ledger ids: a writer open at preview time
// commits a row with an id lower than ids the preview already saw.
//
// A movement restored from another cluster keeps an id this cluster may not
// have reached, which would refuse every new preview. The first branch therefore
// also needs the row itself to be inserted at or above xmax. See
// requireComparablePreview for the arithmetic.
const movedSinceSnapshotSQL = `SELECT EXISTS(SELECT 1 FROM mdm_cohort_source_movements WHERE writer_xid>=pg_snapshot_xmax($1::pg_snapshot) AND writer_xid<>pg_current_xact_id()
 AND pg_snapshot_xmax(pg_current_snapshot())::text::bigint-1-mod(pg_snapshot_xmax(pg_current_snapshot())::text::bigint-1-xmin::text::bigint,4294967296)>=pg_snapshot_xmax($1::pg_snapshot)::text::bigint)
 OR EXISTS(SELECT 1 FROM mdm_cohort_source_movements WHERE writer_xid=ANY(ARRAY(SELECT pg_snapshot_xip($1::pg_snapshot))) AND writer_xid<>pg_current_xact_id())`

// requireComparablePreview refuses a preview whose saved snapshot does not order
// against this cluster's transaction ids. A dump restored into a new cluster
// keeps the snapshot while the counter starts again lower, so a later writer
// would look older than the preview and pass the fence.
//
// A preview is always inserted after its own snapshot, so its row id is at or
// above the snapshot's xmax. A restore re-inserts the row under the new
// cluster's id. If that id is still at or above xmax, every later writer is too
// and the fence holds; if not, the preview is refused. xmin has 32 bits, so it is
// widened to the newest full id at or below the current horizon.
func requireComparablePreview(ctx context.Context, tx pgx.Tx, previewID string) error {
	var ordered bool
	if err := tx.QueryRow(ctx, `SELECT horizon-mod(horizon-preview.xmin::text::bigint,4294967296)>=pg_snapshot_xmax(preview.source_snapshot)::text::bigint
 FROM mdm_cohort_previews preview CROSS JOIN (SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint-1 AS horizon) latest WHERE preview.id=$1`, previewID).Scan(&ordered); err != nil {
		return err
	}
	if !ordered {
		return ErrConflict
	}
	return nil
}

const (
	sourceLockAttempts = 5
	sourceLockMinPause = 50 * time.Millisecond
	sourceLockMaxPause = 200 * time.Millisecond
)

// sourceLockBusyError marks the one refusal worth retrying: the final fence's
// NOWAIT source lock met an open writer. The same SQLSTATE from any other
// statement is not this error and returns at once.
type sourceLockBusyError struct{ err error }

func (e sourceLockBusyError) Error() string { return e.err.Error() }
func (e sourceLockBusyError) Unwrap() error { return e.err }

// sourceLockRefusal returns the retryable conflict for a NOWAIT lock failure,
// or nil when err is any other failure.
func sourceLockRefusal(err error) error {
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) && pgError.Code == "55P03" {
		return sourceLockBusyError{fmt.Errorf("%w: source fence refused: %w", ErrConflict, err)}
	}
	return nil
}

// withSourceLockRetry runs one whole transaction, and runs it again from the
// start when its only refusal was a busy source lock. Every attempt re-reads
// and re-checks everything, inside the caller's operation deadline.
func withSourceLockRetry(ctx context.Context, acquirer store.Acquirer, options pgx.TxOptions, operation func(pgx.Tx) error) error {
	for attempt := 1; ; attempt++ {
		err := store.WithTx(ctx, acquirer, options, operation)
		var busy sourceLockBusyError
		if attempt == sourceLockAttempts || !errors.As(err, &busy) {
			return err
		}
		// #nosec G404 -- retry jitter, not a security value.
		pause := time.NewTimer(sourceLockMinPause + rand.N(sourceLockMaxPause-sourceLockMinPause+1))
		select {
		case <-ctx.Done():
			pause.Stop()
			return err
		case <-pause.C:
		}
	}
}

// retainedSnapshot acquires retention protection before BEGIN can establish the
// repeatable-read snapshot. A session lock is mandatory here: a lock SELECT
// inside RR already establishes its snapshot before the function can wait.
func retainedSnapshot(ctx context.Context, pool *pgxpool.Pool, run func(pgx.Tx) error) (err error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	locked := false
	defer func() {
		if locked {
			var released bool
			if e := conn.QueryRow(ctx, `SELECT pg_advisory_unlock_shared(hashtextextended($1,0))`, retentionKey).Scan(&released); e != nil || !released {
				raw := conn.Hijack()
				_ = raw.PgConn().Conn().Close()
				if err == nil {
					err = ErrUnavailable
				}
				return
			}
		}
		conn.Release()
	}()
	locked = true
	if _, err = conn.Exec(ctx, `SELECT pg_advisory_lock_shared(hashtextextended($1,0))`, retentionKey); err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = run(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type HeadWitness struct {
	Source    string  `json:"source_name"`
	Operation string  `json:"operation"`
	OldKey    *string `json:"old_key"`
	NewKey    *string `json:"new_key"`
	OldRow    *string `json:"old_row"`
	NewRow    *string `json:"new_row"`
}

// finalFence follows every normal lock, write and immediate constraint check.
// NOWAIT adds no waiting edge to the existing lifecycle/workload lock order.
// Expected own head changes are constructed from intended complete rows before
// their DML, never inferred by reading whatever the movement trigger recorded.
func finalFence(ctx context.Context, tx pgx.Tx, snapshot string, expected []HeadWitness) error {
	if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT lock_mdm_cohort_sources()`); err != nil {
		if busy := sourceLockRefusal(err); busy != nil {
			return busy
		}
		return fmt.Errorf("%w: source fence refused: %w", ErrConflict, err)
	}
	var moved bool
	if err := tx.QueryRow(ctx, movedSinceSnapshotSQL, snapshot).Scan(&moved); err != nil {
		return err
	}
	if moved {
		return ErrConflict
	}
	// Both directions and multiplicity matter, including a missing expected write.
	var unexpected bool
	if err := tx.QueryRow(ctx, `WITH actual AS (
 SELECT source_name,operation,old_key,new_key,old_row,new_row FROM mdm_cohort_source_movements WHERE writer_xid=pg_current_xact_id()
 ), expected AS (
 SELECT source_name,operation,old_key,new_key,old_row,new_row
 FROM jsonb_to_recordset($1::jsonb) item(source_name text,operation text,old_key bytea,new_key bytea,old_row bytea,new_row bytea)
 ) SELECT EXISTS((SELECT * FROM actual EXCEPT ALL SELECT * FROM expected) UNION ALL (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual))`, mustJSON(expected)).Scan(&unexpected); err != nil {
		return err
	}
	if unexpected {
		return fmt.Errorf("%w: unexpected publication source mutation", ErrConflict)
	}
	return nil
}

// PruneMovements reclaims a single bounded page of expired, unpublished
// previews and movements visible to every still-valid preview. The existing
// definer enforces the retention handshake; the app has no direct DELETE grant.
func (s *Service) PruneMovements(ctx context.Context) (int64, error) {
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	var count int64
	err := s.pool.QueryRow(ctx, `SELECT prune_mdm_cohort_source_movements($1)`, signedBound(s.limits.CleanupItems)).Scan(&count)
	return count, err
}
