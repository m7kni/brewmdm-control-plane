// Package baseline resolves the policy target shared by delivery and receipts.
package baseline

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Selection identifies the winning activation. A zero fleet revision means
// there is no policy for this endpoint.
type Selection struct {
	Revision      int64
	Kind          string
	GroupID       *uuid.UUID
	GroupRevision int64
}

// Select is SelectMany for one device.
func Select(ctx context.Context, tx pgx.Tx, fleetRevision int64, deviceID uuid.UUID) (Selection, error) {
	selected, err := SelectMany(ctx, tx, fleetRevision, []uuid.UUID{deviceID})
	if err != nil {
		return Selection{}, err
	}
	return selected[deviceID], nil
}

// SelectMany requires the caller to hold policy_state through the decision and
// supply its fleet revision. An explicit device policy wins over the highest
// priority group. Group eligibility follows the activation's pinned revision,
// not the group's current membership. A tie never falls back to fleet: it
// refuses the whole set. The number of statements does not depend on the number
// of devices, and the result has an entry for each of them.
func SelectMany(ctx context.Context, tx pgx.Tx, fleetRevision int64, deviceIDs []uuid.UUID) (map[uuid.UUID]Selection, error) {
	result := make(map[uuid.UUID]Selection, len(deviceIDs))
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (endpoint_id) endpoint_id, baseline_revision FROM policy_scoped_activations
		WHERE selector_kind='device' AND endpoint_id=ANY($1::uuid[]) ORDER BY endpoint_id, baseline_revision DESC`, deviceIDs)
	if err != nil {
		return nil, err
	}
	var deviceID uuid.UUID
	var revision int64
	if _, err := pgx.ForEachRow(rows, []any{&deviceID, &revision}, func() error {
		result[deviceID] = Selection{Revision: revision, Kind: "device"}
		return nil
	}); err != nil {
		return nil, err
	}
	others := make([]uuid.UUID, 0, len(deviceIDs))
	for _, id := range deviceIDs {
		if _, found := result[id]; !found {
			others = append(others, id)
			result[id] = Selection{Revision: fleetRevision, Kind: "fleet"}
		}
	}
	if len(others) == 0 {
		return result, nil
	}
	rows, err = tx.Query(ctx, `
		WITH latest AS (
		  SELECT DISTINCT ON (group_id) baseline_revision, group_id, group_revision, group_priority
		  FROM policy_scoped_activations WHERE selector_kind='group'
		  ORDER BY group_id, baseline_revision DESC
		)
		SELECT membership.endpoint_id, latest.baseline_revision, latest.group_id, latest.group_revision, latest.group_priority
		FROM latest
		JOIN device_group_memberships AS membership ON membership.group_id=latest.group_id AND membership.revision=latest.group_revision
		WHERE membership.endpoint_id=ANY($1::uuid[])
		ORDER BY membership.endpoint_id, latest.group_priority DESC, latest.baseline_revision DESC`, others)
	if err != nil {
		return nil, err
	}
	var group pgtype.UUID
	var groupRevision int64
	var priority int
	highest := make(map[uuid.UUID]int)
	if _, err := pgx.ForEachRow(rows, []any{&deviceID, &revision, &group, &groupRevision, &priority}, func() error {
		if !group.Valid || groupRevision <= 0 {
			return errors.New("invalid group policy activation")
		}
		if first, found := highest[deviceID]; found {
			if priority == first {
				return errors.New("ambiguous group policy activation")
			}
			return nil
		}
		id := uuid.UUID(group.Bytes)
		highest[deviceID] = priority
		result[deviceID] = Selection{Revision: revision, Kind: "group", GroupID: &id, GroupRevision: groupRevision}
		return nil
	}); err != nil {
		return nil, err
	}
	return result, nil
}
