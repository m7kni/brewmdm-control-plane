package brewfile

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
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
	id, err := canonicalid.Read(set.ID)
	if err != nil {
		return nil, ErrUnavailable
	}
	m, err := codeownership.ReadTx(ctx, tx, "brewfile", id, nil)
	if err != nil || m == nil {
		return m, err
	}
	if set.TargetDeviceID != nil {
		return m, nil
	}
	document, err := ParseStructuredSource(set.Source, set.Authoritative)
	if err != nil {
		return m, nil
	}
	entries := make([]map[string]any, 0, len(document.Entries))
	for _, entry := range document.Entries {
		entries = append(entries, map[string]any{"kind": string(entry.Kind), "value": entry.Value})
	}
	spec := map[string]any{"name": set.Name, "entries": entries, "authoritative": set.Authoritative}
	if set.TargetGroup != nil {
		var key, kind string
		err = tx.QueryRow(ctx, `SELECT coalesce(k.resource_key, 'imported-' || CASE WHEN r.group_id IS NULL THEN 'staticgroup-' ELSE 'dynamicgroup-' END || g.id::text), CASE WHEN r.group_id IS NULL THEN 'StaticGroup' ELSE 'DynamicGroup' END FROM device_groups g LEFT JOIN device_group_rules r ON r.group_id=g.id LEFT JOIN fleet_config_resource_keys k ON k.resource_class='group' AND k.resource_id=g.id WHERE g.id=$1`, set.TargetGroup.GroupID).Scan(&key, &kind)
		if err != nil {
			return nil, ErrUnavailable
		}
		spec["target"] = map[string]any{"kind": kind, "key": key, "revision": set.TargetGroup.Revision, "priority": set.TargetGroup.Priority}
	}
	actual, err := json.Marshal(map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "Brewfile", "key": m.ResourceKey, "desiredState": "present", "spec": spec})
	if err != nil {
		return nil, ErrUnavailable
	}
	return codeownership.ReadTx(ctx, tx, "brewfile", id, actual)
}
