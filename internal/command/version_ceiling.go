package command

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// admitVersionCeilings refuses an install or upgrade the ceilings of one policy
// baseline do not admit on one endpoint. It runs when an operation is created,
// again when it is offered and again when it starts, because the newest
// available version can pass a ceiling between those points.
func admitVersionCeilings(ctx context.Context, tx pgx.Tx, endpointID uuid.UUID, baselineRevision int64, operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, caskPolicy *protocol.HomebrewCaskUpgradePolicyV1) error {
	return classifyCeiling(versionceiling.Admit(ctx, tx, endpointID, baselineRevision, operation, target, caskPolicy))
}

func classifyCeiling(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, versionceiling.ErrHeldBack):
		return ErrVersionCeiling
	default:
		return ErrUnavailable
	}
}

// admitTargetVersionCeilings checks both signed snapshots of authority: the
// baseline the target is bound to and, if different, the currently selected
// baseline. The caller holds the policy lock. Selection must not relax the
// bound ceilings, and neither check rewrites the target's policy identity.
func admitTargetVersionCeilings(ctx context.Context, tx pgx.Tx, target lockedTargetState, selectedBaseline int64) error {
	operation, reference, caskPolicy, ok := protocolOperation(target.commandKind, target.packageKind, target.packageID, target.caskUpgradePolicy)
	if !ok {
		return ErrUnavailable
	}
	if operation != protocol.HomebrewPolicyOperationV1Install && operation != protocol.HomebrewPolicyOperationV1Upgrade {
		return nil
	}
	if selectedBaseline <= 0 {
		return ErrUnavailable
	}
	var boundBaseline int64
	if err := tx.QueryRow(ctx, `SELECT baseline_revision FROM policy_effective_bundles
		WHERE device_id=$1 AND effective_revision=$2`, target.endpointID, target.policyRevision).Scan(&boundBaseline); err != nil {
		return ErrUnavailable
	}
	if err := admitVersionCeilings(ctx, tx, target.endpointID, boundBaseline, operation, reference, caskPolicy); err != nil || selectedBaseline == boundBaseline {
		return err
	}
	return admitVersionCeilings(ctx, tx, target.endpointID, selectedBaseline, operation, reference, caskPolicy)
}
