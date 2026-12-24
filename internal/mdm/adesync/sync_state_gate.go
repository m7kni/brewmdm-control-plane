package adesync

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// The sync-state row of a server is the fence between bridge assignment
// readers (FOR SHARE) and sync, assignment and receipt writers (FOR UPDATE).
// PostgreSQL row locks are not queued fairly: a FOR SHARE request is granted
// at once while a FOR UPDATE request waits on another share holder, so a
// stream of overlapping readers (initial-window check-ins, SCEP issuances and
// profile reservations waiting on their own later locks) can starve a writer
// indefinitely
// (BMC-0340). Advisory locks are heavyweight locks, whose requests queue in
// order, so the fence (HoldBridgeAssignmentFence) and every writer first
// take this per-server gate in the matching mode, immediately before the row
// lock: readers shared, writers exclusive. A reader that arrives after a
// waiting writer then queues behind it, and the writer waits only for the
// readers already admitted.
//
// The gate is only ever a transaction's first lock, so a transaction waiting
// on it holds nothing and cannot be part of a cycle; it adds no edge to the
// BMC-0338 lock order, where it occupies the sync-state row's first place.
// ReadBridgeAssignment, which a caller may reach holding other locks, takes
// the row alone, as before; every production caller has already taken the
// fence, so none is admitted to the row ahead of a waiting writer. The key
// names the row it fences.
const (
	syncStateGateShared    = `SELECT pg_advisory_xact_lock_shared(hashtextextended('brewmdm.mdm_ade_sync_state/v1:'||$1,0))`
	syncStateGateExclusive = `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.mdm_ade_sync_state/v1:'||$1,0))`
)

// enterSyncStateRead takes the gate shared, before a FOR SHARE of the row.
func enterSyncStateRead(ctx context.Context, tx pgx.Tx, server string) error {
	if _, err := tx.Exec(ctx, syncStateGateShared, server); err != nil {
		return ErrUnavailable
	}
	return nil
}

// enterSyncStateWrite takes the gate exclusively, before a FOR UPDATE of the
// row or the first-state INSERT.
func enterSyncStateWrite(ctx context.Context, tx pgx.Tx, server string) error {
	if _, err := tx.Exec(ctx, syncStateGateExclusive, server); err != nil {
		return ErrUnavailable
	}
	return nil
}
