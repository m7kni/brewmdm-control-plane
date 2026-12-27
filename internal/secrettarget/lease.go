package secrettarget

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// LockGroupWriter serialises protected target admission with graph and roster
// writers. Acquire it before group row locks and before reading any affected
// roster, and hold it through commit. A missing lease row is an error.
func LockGroupWriter(ctx context.Context, tx pgx.Tx) error {
	var singleton bool
	return tx.QueryRow(ctx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE`).Scan(&singleton)
}

// PublishAccessChange gives the locked lease a new row version when a
// scope or rule is assigned. Serializable applies take a snapshot before
// locking enrolments. PostgreSQL must reject that snapshot if an assignment
// committed meanwhile, even if no group roster changed. Hold LockGroupWriter.
func PublishAccessChange(ctx context.Context, tx pgx.Tx) error {
	var singleton bool
	return tx.QueryRow(ctx, `UPDATE group_protected_target_lease SET singleton=true WHERE singleton RETURNING singleton`).Scan(&singleton)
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

// TryGroupDelivery is for a caller already holding a correlation endpoint.
// A group writer can need that endpoint, so roll back rather than wait here.
func TryGroupDelivery(ctx context.Context, tx pgx.Tx) (bool, error) {
	return tryGroupLock(ctx, tx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR SHARE NOWAIT`)
}

// TryLockGroupDelivery acquires the shared protected-target lease without
// blocking so fetches already holding a device lock never wait on a group
// writer. It returns (false, nil) on lock contention (SQLSTATE 55P03) and an
// error if the lease row is missing or unreadable.
func TryLockGroupDelivery(ctx context.Context, tx pgx.Tx) (bool, error) {
	return TryGroupDelivery(ctx, tx)
}

// TryGroupWriter is the nonblocking writer variant for a caller already
// holding the correlation endpoint.
func TryGroupWriter(ctx context.Context, tx pgx.Tx) (bool, error) {
	return tryGroupLock(ctx, tx, `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE NOWAIT`)
}

func tryGroupLock(ctx context.Context, tx pgx.Tx, query string) (bool, error) {
	var held bool
	err := tx.QueryRow(ctx, query).Scan(&held)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "55P03" {
		return false, nil
	}
	return held, err
}
