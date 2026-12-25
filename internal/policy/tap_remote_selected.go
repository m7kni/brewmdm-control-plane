package policy

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// SelectedTapRemotes reports, for each device, the remote of each tap that the
// policy now selected for it trusts, by canonical tap name. Only an Owner can
// publish that policy or a Brewfile behind it. A device that follows no policy
// has no entry. The statement count depends on the number of baselines followed,
// not on the number of devices. It locks policy_state exclusively until tx
// ends, so the caller takes its quota lock first and its target locks after.
func SelectedTapRemotes(ctx context.Context, tx pgx.Tx, deviceIDs []uuid.UUID) (map[uuid.UUID]map[string]string, error) {
	coordinates, err := LockSelectedCoordinatesMany(ctx, tx, deviceIDs)
	if err != nil {
		return nil, err
	}
	return selectedTapRemotesForCoordinates(ctx, tx, coordinates)
}

// SelectedTapRemotesShared is SelectedTapRemotes in shared policy_state mode,
// for delivery-time callers that hold or only need a shared lock and must not
// upgrade to FOR UPDATE in the same transaction (#126).
func SelectedTapRemotesShared(ctx context.Context, tx pgx.Tx, deviceIDs []uuid.UUID) (map[uuid.UUID]map[string]string, error) {
	coordinates, err := LockSelectedCoordinatesManyShared(ctx, tx, deviceIDs)
	if err != nil {
		return nil, err
	}
	return selectedTapRemotesForCoordinates(ctx, tx, coordinates)
}

func selectedTapRemotesForCoordinates(ctx context.Context, tx pgx.Tx, coordinates map[uuid.UUID]SelectedCoordinates) (map[uuid.UUID]map[string]string, error) {
	queries := policydb.New(tx)
	byBaseline := make(map[int64]map[string]string)
	result := make(map[uuid.UUID]map[string]string, len(coordinates))
	for deviceID, selected := range coordinates {
		remotes, read := byBaseline[selected.BaselineRevision]
		if !read {
			var err error
			if remotes, err = baselineTapRemotes(ctx, tx, queries, selected.BaselineRevision); err != nil {
				return nil, err
			}
			byBaseline[selected.BaselineRevision] = remotes
		}
		result[deviceID] = remotes
	}
	return result, nil
}

func baselineTapRemotes(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, revision int64) (map[string]string, error) {
	baseline, err := queries.GetCurrentPolicyBaseline(ctx, revision)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	payload, _, err := projectEffectivePayloadV2(baseline, readerProjectionV1{})
	if err != nil {
		return nil, err
	}
	selection, err := resolveTapTrust(ctx, tx, queries, revision, payload)
	if err != nil {
		return nil, err
	}
	remotes := make(map[string]string, len(selection.entries))
	for _, entry := range selection.entries {
		remotes[entry.Identity] = entry.Remote
	}
	return remotes, nil
}
