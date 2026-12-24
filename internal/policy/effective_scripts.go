package policy

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A v11 reader gets no policy until its replay ledger is acknowledged. The caller
// already holds the current endpoint, key and session locks. Read readiness before
// the head. Releasing a successful savepoint keeps the row lock until the outer
// delivery transaction commits.
func lockScriptIssuanceReadiness(ctx context.Context, tx pgx.Tx, instanceID, deviceID uuid.UUID) (bool, error) {
	probe, err := tx.Begin(ctx)
	if err != nil {
		return false, ErrPolicyUnavailable
	}
	var ready bool
	err = probe.QueryRow(ctx, `SELECT readiness.first_acknowledged_at IS NOT NULL
		AND readiness.publication_id IS NOT NULL AND readiness.refused_at IS NULL AND readiness.reason IS NULL
		FROM public.managed_script_readiness AS readiness
		JOIN public.managed_endpoints AS device ON device.id=readiness.device_id
		WHERE readiness.device_id=$1 AND readiness.instance_id=$2 AND device.platform='macos'
		FOR SHARE OF readiness NOWAIT`, deviceID, instanceID).Scan(&ready)
	if err != nil {
		// A missing row or recoverable read error is not ready. Roll back the
		// probe so a failed statement does not abort the transaction.
		if probe.Rollback(ctx) != nil {
			return false, ErrPolicyUnavailable
		}
		return false, nil
	}
	if probe.Commit(ctx) != nil {
		return false, ErrPolicyUnavailable
	}
	return ready, nil
}

// storedScripts says whether a stored policy v6 carries administrator scripts. No
// policy may carry one now, so the caller replaces it.
func storedScripts(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, effectiveRevision int64) (bool, error) {
	var carries bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM managed_script_issuance_sets WHERE device_id=$1 AND effective_revision=$2)`, deviceID, effectiveRevision).Scan(&carries); err != nil {
		return false, ErrPolicyUnavailable
	}
	return carries, nil
}

// equalsStored reports whether a decoded wire value equals a stored database
// value; a negative stored value matches nothing.
func equalsStored(wire uint64, stored int64) bool {
	if stored < 0 {
		return false
	}
	return wire == uint64(stored)
}
