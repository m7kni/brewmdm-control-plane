package command

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// The caller holds the endpoint and active key locks. Creation needs one
// live session. Delivery and start must use the session that made the call,
// even if another session for the same key could run the operation.
func requireLinuxExecutor(ctx context.Context, tx pgx.Tx, device, key uuid.UUID, session *uuid.UUID) error {
	err := deviceauthority.LockLinuxFormulaExecutor(ctx, tx, device, key, session)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// Only the three package operations with a contained Linux executor may
// cross this boundary. The v1 request validator enforces tap qualification.
func linuxFormulaOperation(command, kind string) bool {
	return kind == "formula" && (command == "homebrew-install" || command == "homebrew-upgrade" || command == "homebrew-uninstall")
}

var ErrLinuxBottle = fmt.Errorf("%w: no current Linux bottle", ErrConflict)

// Share the catalogue, architecture and freshness checks with poll selection.
const linuxBottleRows = `SELECT b.package_identity FROM device_fact_heads h
		JOIN device_fact_observations f ON f.device_id=h.device_id AND f.id=h.observation_id
		JOIN catalogue_availability_baseline_state current ON current.singleton
		JOIN catalogue_availability_baseline_snapshots s ON s.id=current.current_snapshot_id
		JOIN catalogue_availability_baseline_rows b ON b.snapshot_id=s.id
		WHERE h.device_id=$1 AND b.package_kind='formula' AND b.platform='linux'
			AND b.architecture=f.facts #>> '{hardware,architecture}' AND b.status='bottle'
			AND s.complete AND s.freshness_state='fresh'
			AND s.source_as_of BETWEEN statement_timestamp()-make_interval(secs => $3) AND statement_timestamp()`

// Bind every verb to the policy issued for the executor. Install and upgrade
// need a current bottle for this device's architecture, even when the formula
// has no inventory row. Removal needs no download.
func requireLinuxFormulaEvidence(ctx context.Context, tx pgx.Tx, device uuid.UUID, command, identity string, revision int64) error {
	digest, err := deviceauthv2.ReaderCapabilitySetDigestV11(deviceauthv2.LinuxFormulaReaderCapabilitiesV11())
	if err != nil {
		return ErrUnavailable
	}
	var issued bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM policy_effective_bundles
		WHERE device_id=$1 AND effective_revision=$2 AND reader_capability_set_digest=decode($3,'hex'))`,
		device, revision, digest).Scan(&issued); err != nil {
		return ErrUnavailable
	}
	if !issued {
		return ErrConflict
	}
	if command == "homebrew-uninstall" {
		return nil
	}

	limits, err := availabilityindex.LimitsV1()
	if err != nil {
		return ErrUnavailable
	}
	var fresh bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (
		`+linuxBottleRows+` AND b.package_identity=$2
	)`, device, identity, limits.StaleAfter.Seconds()).Scan(&fresh)
	if err != nil {
		return ErrUnavailable
	}
	if !fresh {
		return ErrLinuxBottle
	}
	return nil
}

// An exact start replay still needs the executor. Once a start is durable,
// changes to the catalogue cannot revoke its receipt or stop reconciliation.
func (target lockedTargetState) requireExecutor(ctx context.Context, tx pgx.Tx, session uuid.UUID) error {
	if !target.linux {
		return nil
	}
	if !linuxFormulaOperation(target.commandKind, target.packageKind) {
		return ErrUnauthorized
	}
	return requireLinuxExecutor(ctx, tx, target.endpointID, target.activeKeyID, &session)
}

// A wait belongs to this target only. Recheck it on the next poll without
// consuming an attempt, changing eligibility times or replacing a live lease.
func (target lockedTargetState) linuxOfferBlocked(ctx context.Context, tx pgx.Tx, previous string) (bool, error) {
	err := requireLinuxFormulaEvidence(ctx, tx, target.endpointID, target.commandKind, target.packageID, target.policyRevision)
	var reason string
	switch {
	case errors.Is(err, ErrLinuxBottle):
		reason = "missing-bottle"
	case errors.Is(err, ErrConflict):
		reason = "policy-unavailable"
	case err != nil:
		return false, err
	}
	if previous != reason {
		if _, err := tx.Exec(ctx, `UPDATE operation_targets SET offer_block_reason=NULLIF($3,'')
			WHERE operation_id=$1 AND endpoint_id=$2`, target.operationID, target.endpointID, reason); err != nil {
			return false, ErrUnavailable
		}
	}
	return reason != "", nil
}
