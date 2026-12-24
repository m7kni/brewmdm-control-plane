package checkin

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// activationLockPending reports that a held iPhone or iPad still waits for the
// Activation Lock request the mdm.ade.activationLock setting asks for (#4378).
// It is settled by Apple's answer, by an unknown answer, or when the hold is no
// longer open for a request. This only reads: the request seals a code and calls
// Apple between transactions, so the enrolment lock worker makes it
// (activationlock.Service.LockWaitingEnrolments). The caller applies the hold
// limit, which wins over a request that has not settled.
func activationLockPending(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	settings := runtimesettings.NewStore(nil, runtimesettings.Shipped)
	on, err := runtimesettings.ADEActivationLock.Get(ctx, settings.InTx(tx))
	if err != nil || !on {
		return false, err
	}
	var pending bool
	err = tx.QueryRow(ctx, `
		SELECT mdm_activation_lock_open_hold($1) IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM mdm_activation_lock_server_code_status($1) code
			WHERE code.escrow_current AND code.latest_outcome IS NOT NULL)`, enrolment).Scan(&pending)
	return pending, err
}
