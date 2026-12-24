package brewfile

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func authorizeOwnershipReadTx(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.BrewfilesManage); err != nil {
		return ErrForbidden
	}
	return nil
}

// setOwnership is called in the same repeatable-read transaction that loaded
// set. Unsupported actual semantics remain explicitly unknown, never in-sync.
func setOwnership(ctx context.Context, tx pgx.Tx, set Set) (*codeownership.Metadata, error) {
	items := []Set{set}
	if err := attachBrewfileOwnership(ctx, tx, items); err != nil {
		return nil, err
	}
	return items[0].Ownership, nil
}

// Fetch only owned Brewfiles, including the group evidence needed to compare
// a scoped target. Unowned rows keep their nil metadata.
func attachBrewfileOwnership(ctx context.Context, tx pgx.Tx, items []Set) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, len(items))
	index := make(map[string]int, len(items))
	for i, item := range items {
		ids[i] = item.ID
		index[item.ID] = i
	}
	rows, err := tx.Query(ctx, `SELECT b.id::text,o.state,k.resource_key,r.source_revision,encode(r.bundle_digest,'hex'),r.id::text,
 r.token_id::text,r.minted_by_user_id::text,u.display_name,r.applied_at,o.version,o.desired,
 coalesce(gk.resource_key,'imported-' || CASE WHEN rule.group_id IS NULL THEN 'staticgroup-' ELSE 'dynamicgroup-' END || b.target_group_id::text,''),
 CASE WHEN rule.group_id IS NULL THEN 'StaticGroup' ELSE 'DynamicGroup' END
 FROM brewfiles b
 JOIN fleet_config_resource_keys k ON k.resource_class='brewfile' AND k.resource_id=b.id
 JOIN fleet_config_resource_ownership o ON o.resource_key=k.resource_key
 JOIN fleet_config_apply_receipts r ON r.id=o.receipt_id
 JOIN users u ON u.id=r.minted_by_user_id
 LEFT JOIN device_group_rules rule ON rule.group_id=b.target_group_id
 LEFT JOIN fleet_config_resource_keys gk ON gk.resource_class='group' AND gk.resource_id=b.target_group_id
 WHERE b.id=ANY($1::text[]::uuid[])`, ids)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var m codeownership.Metadata
		var id, userID, key, kind string
		var tokenID, userName *string
		var desired []byte
		if err := rows.Scan(&id, &m.State, &m.ResourceKey, &m.SourceRevision, &m.BundleDigest, &m.ReceiptID, &tokenID, &userID, &userName, &m.LastApply, &m.Version, &desired, &key, &kind); err != nil {
			return ErrUnavailable
		}
		i, ok := index[id]
		if !ok {
			return ErrUnavailable
		}
		item := &items[i]
		m.AppliedBy(tokenID, userID, userName)
		actual, err := actualBrewfile(*item, m.ResourceKey, key, kind)
		if err != nil {
			return ErrUnavailable
		}
		m.CompareActual(actual, desired)
		item.Ownership = &m
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

func actualBrewfile(set Set, resourceKey, key, kind string) ([]byte, error) {
	if set.TargetDeviceID != nil {
		return nil, nil
	}
	document, err := ParseStructuredSource(set.Source, set.Authoritative)
	if err != nil {
		return nil, nil
	}
	entries := make([]map[string]any, 0, len(document.Entries))
	for _, entry := range document.Entries {
		entries = append(entries, map[string]any{"kind": string(entry.Kind), "value": entry.Value})
	}
	spec := map[string]any{"name": set.Name, "entries": entries, "authoritative": set.Authoritative}
	if set.TargetGroup != nil {
		spec["target"] = map[string]any{"kind": kind, "key": key, "revision": set.TargetGroup.Revision, "priority": set.TargetGroup.Priority}
	}
	return json.Marshal(map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "Brewfile", "key": resourceKey, "desiredState": "present", "spec": spec})
}
