package policy

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// The singleton policy_state row fences concurrent policy readers (FOR SHARE)
// against policy, key and fleet writers (FOR UPDATE). PostgreSQL row locks are
// not queued fairly: a FOR SHARE request is granted at once while a FOR UPDATE
// request waits on another share holder, so overlapping device fetches and
// reads can starve an activation or key change indefinitely (#126). Advisory
// locks are heavyweight locks whose requests queue in order, so every locker
// takes this fixed-key gate in the matching mode immediately before locking
// policy_state: readers shared, writers exclusive. A reader arriving after a
// waiting writer then queues behind it, and the writer waits only for readers
// already admitted.
//
// The gate sits directly before policy_state in the lock order, so it adds no
// cycle to any existing lock-order proof. Never take the shared gate and then
// the exclusive gate in the same transaction: PostgreSQL deadlocks (40P01) on
// concurrent upgrades.
const (
	policyStateGateShared    = `SELECT pg_advisory_xact_lock_shared(hashtextextended('brewmdm.policy_state/v1',0))`
	policyStateGateExclusive = `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.policy_state/v1',0))`
)

// EnterPolicyStateRead takes the policy_state fairness gate in shared mode.
// Callers must take it immediately before locking policy_state FOR SHARE.
func EnterPolicyStateRead(ctx context.Context, tx pgx.Tx) error {
	if ctx == nil || tx == nil {
		return ErrPolicyUnavailable
	}
	_, err := tx.Exec(ctx, policyStateGateShared)
	return err
}

// EnterPolicyStateWrite takes the policy_state fairness gate in exclusive mode.
// Callers must take it immediately before locking policy_state FOR UPDATE.
func EnterPolicyStateWrite(ctx context.Context, tx pgx.Tx) error {
	if ctx == nil || tx == nil {
		return ErrPolicyUnavailable
	}
	_, err := tx.Exec(ctx, policyStateGateExclusive)
	return err
}

// LockStateForShare takes the policy_state fairness gate in shared mode and
// locks the singleton policy_state row FOR SHARE.
func LockStateForShare(ctx context.Context, tx pgx.Tx) (policydb.LockPolicyStateSharedRow, error) {
	if err := EnterPolicyStateRead(ctx, tx); err != nil {
		return policydb.LockPolicyStateSharedRow{}, err
	}
	return policydb.New(tx).LockPolicyStateShared(ctx)
}

// LockStateForUpdate takes the policy_state fairness gate in exclusive mode and
// locks the singleton policy_state row FOR UPDATE.
func LockStateForUpdate(ctx context.Context, tx pgx.Tx) (policydb.LockPolicyStateRow, error) {
	if err := EnterPolicyStateWrite(ctx, tx); err != nil {
		return policydb.LockPolicyStateRow{}, err
	}
	return policydb.New(tx).LockPolicyState(ctx)
}
