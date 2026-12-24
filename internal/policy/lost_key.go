package policy

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// LeftOutPolicyKeyLost is why a Mac was left out: the server lost the key that
// Mac accepts, so it has no current policy to bind work to.
const LeftOutPolicyKeyLost = "policy-key-lost"

// ErrPolicyKeyLost means the server lost the policy signing key of every Mac
// that was asked for.
var ErrPolicyKeyLost = errors.New("the policy signing key of every selected Mac was lost")

// LeftOutMac is one Mac that new work passed over, and why. It has the shape of
// a group's skipped Linux device. The lists stay apart, because a group's skipped
// members can be read again later and the lost keys cannot.
type LeftOutMac = targetplatform.Skipped

// LeaveOutLostKeyMacs splits off the Macs that hold a lost key and have no
// policy for the revision they follow. Without this one such Mac would refuse
// the work for all the others. A Mac with no policy for any other reason stays,
// and the caller decides about it as before.
func LeaveOutLostKeyMacs(ctx context.Context, tx pgx.Tx, keys WrappingKeyProvider, macs []uuid.UUID) (kept []uuid.UUID, leftOut []LeftOutMac, err error) {
	lost, err := lostKeys(ctx, tx, keys)
	if err != nil {
		return nil, nil, err
	}
	if lost == nil {
		return macs, nil, nil
	}
	coordinates, err := LockSelectedCoordinatesMany(ctx, tx, macs)
	if err != nil {
		return nil, nil, ErrPolicyUnavailable
	}
	var held []uuid.UUID
	var revisions, epochs []int64
	for _, mac := range macs {
		if selected, found := coordinates[mac]; found && lost[selected.SigningEpoch] {
			held, revisions, epochs = append(held, mac), append(revisions, selected.BaselineRevision), append(epochs, selected.SigningEpoch)
		}
	}
	rows, err := tx.Query(ctx, `SELECT held.device_id FROM unnest($1::uuid[],$2::bigint[],$3::bigint[]) AS held(device_id,baseline_revision,signing_epoch)
		WHERE NOT EXISTS (SELECT 1 FROM policy_effective_bundles AS bundle WHERE bundle.device_id=held.device_id
			AND bundle.baseline_revision=held.baseline_revision AND bundle.signing_epoch=held.signing_epoch)`, held, revisions, epochs)
	if err != nil {
		return nil, nil, ErrPolicyUnavailable
	}
	unserved, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, nil, ErrPolicyUnavailable
	}
	out := make(map[uuid.UUID]bool, len(unserved))
	for _, mac := range unserved {
		out[mac] = true
	}
	kept = make([]uuid.UUID, 0, len(macs))
	for _, mac := range macs {
		if out[mac] {
			leftOut = append(leftOut, LeftOutMac{EndpointID: mac.String(), Reason: LeftOutPolicyKeyLost})
		} else {
			kept = append(kept, mac)
		}
	}
	return kept, leftOut, nil
}

// lostKeys says for each epoch whether its key is lost, or nil when every change
// of key was signed. A key is lost when it does not open and it, or a key after
// it, was replaced without its signature: no Mac on it can follow the changes to
// the active key. With no keys to try, every key before such a change counts as
// shut.
func lostKeys(ctx context.Context, tx pgx.Tx, keys WrappingKeyProvider) (map[int64]bool, error) {
	// A change without a document is one the old key could not sign.
	var broken int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(from_epoch),0)::bigint FROM policy_key_changes WHERE document IS NULL`).Scan(&broken); err != nil {
		return nil, ErrPolicyUnavailable
	}
	if broken == 0 {
		return nil, nil
	}
	roots, err := policydb.New(tx).ListPolicySigningRoots(ctx)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	lost := make(map[int64]bool, len(roots))
	for _, root := range roots {
		lost[root.Epoch] = root.Epoch <= broken && !(&Service{keys: keys}).opens(ctx, root)
	}
	if ctx.Err() != nil {
		return nil, ErrPolicyUnavailable
	}
	return lost, nil
}
