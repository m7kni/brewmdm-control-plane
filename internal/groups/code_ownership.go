package groups

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
)

// lockBrowserGroup locks before checking both existing ownership and its
// absence. Apply and suspension take the identical domain-row lock.
func lockBrowserGroup(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE id=$1 FOR UPDATE`, id).Scan(&locked); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return ErrUnavailable
	}
	return codeownership.RequireBrowserMutableTx(ctx, tx, "group", id)
}

// attachGroupOwnership reads evidence only for owned groups in this page. A
// static group's set is comparable only if every member is still exportable.
func attachGroupOwnership(ctx context.Context, tx pgx.Tx, items []Group) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, 0, len(items))
	index := make(map[uuid.UUID]int, len(items))
	for i, item := range items {
		id := uuid.MustParse(item.ID)
		ids = append(ids, id)
		index[id] = i
	}
	rows, err := tx.Query(ctx, `SELECT g.id,o.state,k.resource_key,r.source_revision,encode(r.bundle_digest,'hex'),r.id::text,r.token_id::text,r.minted_by_user_id::text,u.display_name,r.applied_at,o.version,o.desired,
		rule.rule::text,members.ids,COALESCE(members.representable,true)
		FROM device_groups g
		JOIN fleet_config_resource_keys k ON k.resource_class='group' AND k.resource_id=g.id
		JOIN fleet_config_resource_ownership o USING(resource_key)
		JOIN fleet_config_apply_receipts r ON r.id=o.receipt_id
		JOIN users u ON u.id=r.minted_by_user_id
		LEFT JOIN device_group_rules rule ON rule.group_id=g.id
		LEFT JOIN LATERAL (
			SELECT COALESCE(array_agg(m.endpoint_id::text ORDER BY m.endpoint_id),ARRAY[]::text[]) ids,
				bool_and(COALESCE(e.status='active' AND e.authority_version>0,false)) representable
			FROM device_group_memberships m LEFT JOIN managed_endpoints e ON e.id=m.endpoint_id
			WHERE rule.group_id IS NULL AND m.group_id=g.id AND m.revision=g.current_revision
		) members ON rule.group_id IS NULL
		WHERE g.id=ANY($1::uuid[])`, ids)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	bySerial := map[uuid.UUID][]byte{}
	for rows.Next() {
		var id uuid.UUID
		var m codeownership.Metadata
		var tokenID, userName *string
		var userID string
		var desired, rawRule []byte
		var members []string
		var representable bool
		if err := rows.Scan(&id, &m.State, &m.ResourceKey, &m.SourceRevision, &m.BundleDigest, &m.ReceiptID, &tokenID, &userID, &userName, &m.LastApply, &m.Version, &desired, &rawRule, &members, &representable); err != nil {
			return ErrUnavailable
		}
		m.AppliedBy(tokenID, userID, userName)
		item := &items[index[id]]
		if rawRule == nil && namesSerials(desired) {
			bySerial[id] = desired
			item.Ownership = &m
			continue
		}
		actual, err := groupOwnershipResource(*item, m.ResourceKey, rawRule, members, representable)
		if err != nil {
			return ErrUnavailable
		}
		m.CompareActual(actual, desired)
		item.Ownership = &m
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	rows.Close()
	for id, desired := range bySerial {
		item := &items[index[id]]
		same, err := matchesSerialDocument(ctx, tx, *item, id, desired)
		if err != nil {
			return err
		}
		actual := []byte(`{}`)
		if same {
			actual = desired
		}
		item.Ownership.CompareActual(actual, desired)
	}
	return nil
}

// serialDocument is the part of a code-owned static group that names devices by
// serial number.
type serialDocument struct {
	Spec struct {
		Name          string   `json:"name"`
		Description   string   `json:"description"`
		LayerPriority *int32   `json:"layerPriority"`
		SerialNumbers []string `json:"serialNumbers"`
	} `json:"spec"`
}

func namesSerials(desired []byte) bool {
	var document serialDocument
	return json.Unmarshal(desired, &document) == nil && document.Spec.SerialNumbers != nil
}

// matchesSerialDocument compares a group with its document as a plan does: a
// serial that is not enrolled here is not a difference.
func matchesSerialDocument(ctx context.Context, tx pgx.Tx, group Group, id uuid.UUID, desired []byte) (bool, error) {
	var document serialDocument
	if json.Unmarshal(desired, &document) != nil {
		return false, ErrUnavailable
	}
	spec, description := document.Spec, ""
	if group.Description != nil {
		description = *group.Description
	}
	if spec.Name != group.Name || spec.Description != description {
		return false, nil
	}
	if spec.LayerPriority != nil {
		priority, err := ReadLayerPriority(ctx, tx, id)
		if err != nil || priority == nil || *priority != *spec.LayerPriority {
			return false, err
		}
	}
	roster, err := ReadSerialRoster(ctx, tx, id, spec.SerialNumbers)
	return roster.InSync, err
}

func groupOwnershipResource(group Group, key string, rawRule []byte, members []string, representable bool) ([]byte, error) {
	kind := "StaticGroup"
	spec := map[string]any{"name": group.Name}
	if group.Description != nil && *group.Description != "" {
		spec["description"] = *group.Description
	}
	if rawRule != nil {
		kind = "DynamicGroup"
		var rule any
		if err := json.Unmarshal(rawRule, &rule); err != nil {
			return nil, err
		}
		spec["rule"] = rule
	} else {
		if !representable {
			return nil, nil
		}
		spec["members"] = members
	}
	return json.Marshal(map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": kind, "key": key, "desiredState": "present", "spec": spec})
}
