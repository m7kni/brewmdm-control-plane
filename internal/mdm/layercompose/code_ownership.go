package layercompose

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
)

// refuseCodeOwned refuses a console or agent change to an assignment that a
// fleet configuration apply owns. Only group assignments can be owned.
func refuseCodeOwned(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	return codeownership.RequireBrowserMutableTx(ctx, tx, "profile_assignment", id)
}

// ownedPrioritySQL finds a group whose layer priority Git sets now. Git leaves
// the priority to the console when the group's document has none, and while an
// Owner has suspended Git's ownership.
const ownedPrioritySQL = `SELECT k.resource_key,r.source_revision
FROM fleet_config_resource_keys k JOIN fleet_config_resource_ownership o USING(resource_key)
JOIN fleet_config_apply_receipts r ON r.id=o.receipt_id
WHERE k.resource_class='group' AND k.resource_id=$1 AND o.state='code-owned'
AND convert_from(o.desired,'UTF8')::jsonb #> '{spec,layerPriority}' IS NOT NULL`

// priorityOwner returns the refusal for a console or agent change to a priority
// that Git sets, or nil. A writer holds the group row, which apply and
// suspension lock too.
func priorityOwner(ctx context.Context, tx pgx.Tx, group uuid.UUID) (*codeownership.Conflict, error) {
	conflict := &codeownership.Conflict{Code: "code-owned"}
	err := tx.QueryRow(ctx, ownedPrioritySQL, group).Scan(&conflict.ResourceKey, &conflict.SourceRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return conflict, nil
}

// attachAssignmentOwnership adds ownership and drift to the owned assignments
// in this page. An assignment that Git could not describe has unknown drift.
func attachAssignmentOwnership(ctx context.Context, tx pgx.Tx, items []GroupAssignment) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, 0, len(items))
	index := make(map[uuid.UUID]int, len(items))
	for i, item := range items {
		ids = append(ids, item.AssignmentID)
		index[item.AssignmentID] = i
	}
	rows, err := tx.Query(ctx, `SELECT a.id,o.state,k.resource_key,r.source_revision,encode(r.bundle_digest,'hex'),r.id::text,r.token_id::text,r.minted_by_user_id::text,u.display_name,r.applied_at,o.version,o.desired,
	grp.resource_key,l.profile_identifier,l.revision,encode(p.raw_sha256,'hex')
FROM mdm_layer_assignments a
JOIN fleet_config_resource_keys k ON k.resource_class='profile_assignment' AND k.resource_id=a.id
JOIN fleet_config_resource_ownership o USING(resource_key)
JOIN fleet_config_apply_receipts r ON r.id=o.receipt_id
		JOIN users u ON u.id=r.minted_by_user_id
JOIN mdm_layer_assignment_revisions v ON (v.assignment_id,v.revision)=(a.id,a.current_revision)
LEFT JOIN mdm_profile_library_revisions l ON l.profile_id=v.profile_id
LEFT JOIN mdm_profiles p ON p.id=l.profile_id
LEFT JOIN fleet_config_resource_keys grp ON grp.resource_class='group' AND grp.resource_id=a.group_id
WHERE a.id=ANY($1::uuid[])`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var m codeownership.Metadata
		var tokenID, userName *string
		var userID string
		var desired []byte
		var groupKey, identifier, digest *string
		var revision *int32
		if err := rows.Scan(&id, &m.State, &m.ResourceKey, &m.SourceRevision, &m.BundleDigest, &m.ReceiptID, &tokenID, &userID, &userName, &m.LastApply, &m.Version, &desired, &groupKey, &identifier, &revision, &digest); err != nil {
			return err
		}
		m.AppliedBy(tokenID, userID, userName)
		var actual []byte
		if groupKey != nil && identifier != nil && revision != nil && digest != nil {
			if actual, err = json.Marshal(map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "ProfileAssignment", "key": m.ResourceKey, "desiredState": "present",
				"spec": map[string]any{"groupKey": *groupKey, "payloadIdentifier": *identifier, "revision": *revision, "contentDigest": *digest}}); err != nil {
				return err
			}
		}
		m.CompareActual(actual, desired)
		items[index[id]].Ownership = &m
	}
	return rows.Err()
}
