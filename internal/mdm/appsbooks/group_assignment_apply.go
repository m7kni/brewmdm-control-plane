package appsbooks

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// GroupAssignmentTx is one group's assignment of an app that a fleet
// configuration apply sets in its own transaction.
type GroupAssignmentTx struct {
	Actor                             codeownership.ApplyActor
	UnitID, GroupID                   uuid.UUID
	Asset                             Asset
	InstallMode                       string
	RemoveOnUnassign, RemoveOnUnenrol bool
}

// GroupAssignmentDocument names a group's assignment by what is the same on
// every installation. GroupKey is the group's key in Git. The Apps and Books
// location, licence allocation, app configuration, credentials and the automatic
// update choice are not in it.
type GroupAssignmentDocument struct {
	GroupKey         string `json:"groupKey"`
	AdamID           string `json:"adamId"`
	PricingParam     string `json:"pricingParam"`
	InstallMode      string `json:"installMode"`
	RemoveOnUnassign bool   `json:"removeOnUnassign,omitempty"`
	RemoveOnUnenrol  bool   `json:"removeOnUnenrol,omitempty"`
}

func requireApplyAuthority(ctx context.Context, tx pgx.Tx, by codeownership.ApplyActor, capabilities ...authz.Capability) error {
	if err := by.Require(ctx, tx, capabilities...); errors.Is(err, codeownership.ErrForbidden) {
		return ErrAssignmentForbidden
	} else if err != nil {
		return err
	}
	return nil
}

// ApplyGroupAssignmentTx assigns the app to one group, or replaces that group's
// assignment. It makes the console's checks and leaves every other group, the
// licence plan, and the group's app configuration and automatic update choice as
// they are.
func (s *CatalogueService) ApplyGroupAssignmentTx(ctx context.Context, tx pgx.Tx, input GroupAssignmentTx) (uuid.UUID, error) {
	unit, asset, group := input.UnitID, input.Asset, input.GroupID
	if s == nil || tx == nil || unit == uuid.Nil || group == uuid.Nil || asset.AdamID == "" || asset.PricingParam == "" ||
		len(asset.AdamID) > s.assign.AdamIDBytes || len(asset.PricingParam) > s.assign.PricingParamBytes ||
		input.InstallMode != "optional" && input.InstallMode != "required" {
		return uuid.Nil, ErrInvalid
	}
	if err := requireApplyAuthority(ctx, tx, input.Actor, authz.OperationsCreate, authz.FleetRead); err != nil {
		return uuid.Nil, err
	}
	if _, err := lockUnit(ctx, tx, unit); errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrAssignmentNotFound
	} else if err != nil {
		return uuid.Nil, err
	}
	var present bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_catalogue_asset_observations o
 JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=o.snapshot_id
 WHERE o.unit_id=$1 AND r.adam_id=$2 AND r.pricing_param=$3) AND EXISTS(SELECT 1 FROM device_groups WHERE id=$4)`, unit, asset.AdamID, asset.PricingParam, group).Scan(&present); err != nil {
		return uuid.Nil, err
	}
	if !present {
		return uuid.Nil, ErrAssignmentNotFound
	}
	if err := checkAssignmentScope(ctx, tx, input.Actor.UserID, unit, asset, []uuid.UUID{group}); err != nil {
		return uuid.Nil, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, assignmentCapLockKey); err != nil {
		return uuid.Nil, err
	}
	var all, others int
	if err := tx.QueryRow(ctx, `SELECT count(*)+(SELECT count(*) FROM mdm_apps_books_enrolment_assignments WHERE removed_at IS NULL),
 count(*) FILTER (WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3))
 FROM mdm_apps_books_group_assignments WHERE removed_at IS NULL AND (unit_id,adam_id,pricing_param,group_id)<>($1,$2,$3,$4)`,
		unit, asset.AdamID, asset.PricingParam, group).Scan(&all, &others); err != nil {
		return uuid.Nil, err
	}
	if all >= s.assign.AssignmentRows || others >= s.assign.GroupsPerAsset {
		return uuid.Nil, ErrAssignmentCapReached
	}
	rows, err := tx.Query(ctx, `SELECT id,credential_refs::text,group_id,install_mode,remove_on_unassign,remove_on_unenroll,automatic_updates FROM mdm_apps_books_group_assignments
 WHERE (unit_id,adam_id,pricing_param,group_id)=($1,$2,$3,$4) AND removed_at IS NULL FOR UPDATE`, unit, asset.AdamID, asset.PricingParam, group)
	if err != nil {
		return uuid.Nil, err
	}
	old, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[groupIntent])
	if errors.Is(err, pgx.ErrNoRows) {
		old = groupIntent{}
	} else if err != nil {
		return uuid.Nil, err
	}
	next := old
	next.Group, next.Mode, next.Unassign, next.Unenrol = group, input.InstallMode, input.RemoveOnUnassign, input.RemoveOnUnenrol
	if next.Refs == "" {
		next.Refs = "{}"
	}
	if next.Updates == "" {
		next.Updates = AutomaticUpdatesAlwaysOn
	}
	if next == old {
		return old.ID, nil
	}
	if next.Unassign && !old.Unassign || next.Unenrol && !old.Unenrol {
		if err := requireApplyAuthority(ctx, tx, input.Actor, authz.DeviceDestructive); err != nil {
			return uuid.Nil, err
		}
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, err
	}
	return writeGroupIntent(ctx, tx, applyAuditActor(input.Actor), unit, asset, now, old, next)
}

// WithdrawGroupAssignmentsTx withdraws assignments for an apply. As in the
// console, an app with no group left stops allocating licences. It queues no
// uninstall: the caller queues the ones its plan named, once every change is made.
func (s *CatalogueService) WithdrawGroupAssignmentsTx(ctx context.Context, tx pgx.Tx, by codeownership.ApplyActor, ids []uuid.UUID) error {
	if s == nil || tx == nil {
		return ErrInvalid
	}
	if len(ids) == 0 {
		return nil
	}
	if err := requireApplyAuthority(ctx, tx, by, authz.OperationsCreate, authz.FleetRead); err != nil {
		return err
	}
	ctx = by.Attribute(ctx)
	type located struct {
		Unit          uuid.UUID
		Adam, Pricing string
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT unit_id,adam_id,pricing_param FROM mdm_apps_books_group_assignments
 WHERE id=ANY($1::uuid[]) AND removed_at IS NULL ORDER BY unit_id,adam_id,pricing_param`, ids)
	if err != nil {
		return err
	}
	assets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[located])
	if err != nil {
		return err
	}
	for _, item := range assets {
		if _, err := lockUnit(ctx, tx, item.Unit); err != nil {
			return err
		}
		if err := checkAssignmentScope(ctx, tx, by.UserID, item.Unit, Asset{AdamID: item.Adam, PricingParam: item.Pricing}, nil); err != nil {
			return err
		}
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	type ended struct {
		Unit          uuid.UUID
		Adam, Pricing string
		groupIntent
	}
	rows, err = tx.Query(ctx, `UPDATE mdm_apps_books_group_assignments SET removed_at=$2 WHERE id=ANY($1::uuid[]) AND removed_at IS NULL
 RETURNING unit_id,adam_id,pricing_param,id,credential_refs::text,group_id,install_mode,remove_on_unassign,remove_on_unenroll,automatic_updates`, ids, now)
	if err != nil {
		return err
	}
	withdrawn, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ended])
	if err != nil {
		return err
	}
	who := applyAuditActor(by)
	for _, row := range withdrawn {
		if err := auditGroupAssignment(ctx, tx, who, row.Unit, Asset{AdamID: row.Adam, PricingParam: row.Pricing}, now, row.groupIntent, groupIntent{}); err != nil {
			return err
		}
	}
	for _, item := range assets {
		var held bool
		asset := Asset{AdamID: item.Adam, PricingParam: item.Pricing}
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_group_assignments WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3) AND removed_at IS NULL)`,
			item.Unit, asset.AdamID, asset.PricingParam).Scan(&held); err != nil {
			return err
		}
		if held {
			continue
		}
		changed, err := writeLicencePlan(ctx, tx, item.Unit, asset, false)
		if err != nil {
			return err
		}
		if changed {
			if err := auditLicencePlan(ctx, tx, who, item.Unit, asset, false, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// LicenceQueryer reads in the caller's snapshot.
type LicenceQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// ReadLicenceShortfall counts the licences the location lacks if exactly these
// groups, and the devices assigned the app directly, had it. Two devices of one
// registered user share a licence. It is nil when the location does not say how
// many licences are free. It asks Apple for nothing.
func ReadLicenceShortfall(ctx context.Context, q LicenceQueryer, unit uuid.UUID, asset Asset, groups []uuid.UUID) (*int, error) {
	var short *int
	err := q.QueryRow(ctx, `WITH groups AS (SELECT id,current_revision FROM device_groups WHERE id=ANY($4::uuid[])),
members AS (`+assignmentMembersSQL+`
 UNION SELECT enrolment_id FROM mdm_apps_books_enrolment_assignments WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3) AND removed_at IS NULL),
app AS (SELECT r.available_count,r.supported_platforms FROM mdm_apps_books_catalogue_asset_observations o
 JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=o.snapshot_id WHERE (o.unit_id,r.adam_id,r.pricing_param)=($1,$2,$3)),
holders AS (SELECT DISTINCT coalesce(CASE WHEN e.enrolment_type='device' THEN d.serial_number ELSE u.id::text END,e.id::text) AS holder
 FROM members m JOIN mdm_enrolments e ON e.id=m.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id CROSS JOIN app
 LEFT JOIN mdm_apps_books_users u ON u.unit_id=$1 AND e.enrolment_type='user-enrollment-device' AND u.account=`+managedAccountSQL+`
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type IN ('device','user-enrollment-device')
  AND (coalesce(cardinality(app.supported_platforms),0)=0 OR lower(d.platform) IN (SELECT lower(name) FROM unnest(app.supported_platforms) name)))
SELECT CASE WHEN app.available_count IS NOT NULL THEN greatest(0,(SELECT count(*) FROM holders h WHERE NOT EXISTS (SELECT 1 FROM mdm_apps_books_assignments a
 WHERE (a.unit_id,a.adam_id,a.pricing_param,a.serial_number)=($1,$2,$3,h.holder) AND a.assigned))-app.available_count)::integer END FROM app`,
		unit, asset.AdamID, asset.PricingParam, groups).Scan(&short)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return short, err
}

// refuseCodeOwned refuses a console or agent change to a group's assignment that
// an apply owns. The caller holds the row lock.
func refuseCodeOwned(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	return codeownership.RequireBrowserMutableTx(ctx, tx, codeownership.AppStoreAssignment, id)
}

// attachGroupOwnership adds ownership and drift to the owned assignments. One
// that Git could not describe has unknown drift.
func attachGroupOwnership(ctx context.Context, tx pgx.Tx, items map[[3]string]*AssetAssignment) error {
	rows, err := tx.Query(ctx, `SELECT a.id::text,a.unit_id::text,a.adam_id,a.pricing_param,a.group_id::text,o.state,k.resource_key,r.source_revision,encode(r.bundle_digest,'hex'),
 r.id::text,r.token_id::text,r.minted_by_user_id::text,u.display_name,r.applied_at,o.version,o.desired,grp.resource_key
FROM fleet_config_resource_keys k JOIN mdm_apps_books_group_assignments a ON a.id=k.resource_id AND a.removed_at IS NULL
JOIN fleet_config_resource_ownership o USING(resource_key)
JOIN fleet_config_apply_receipts r ON r.id=o.receipt_id
JOIN users u ON u.id=r.minted_by_user_id
LEFT JOIN fleet_config_resource_keys grp ON grp.resource_class='group' AND grp.resource_id=a.group_id
WHERE k.resource_class='app_store_assignment'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, unit, adam, pricing, group, userID string
		var tokenID, userName, groupKey *string
		var desired []byte
		m := codeownership.Metadata{}
		if err := rows.Scan(&id, &unit, &adam, &pricing, &group, &m.State, &m.ResourceKey, &m.SourceRevision, &m.BundleDigest, &m.ReceiptID, &tokenID, &userID, &userName, &m.LastApply, &m.Version, &desired, &groupKey); err != nil {
			return err
		}
		m.AppliedBy(tokenID, userID, userName)
		item, found := items[[3]string{unit, adam, pricing}]
		if !found {
			continue
		}
		for i := range item.Groups {
			assigned := &item.Groups[i]
			if assigned.GroupID != group {
				continue
			}
			var actual []byte
			if groupKey != nil {
				spec := GroupAssignmentDocument{GroupKey: *groupKey, AdamID: adam, PricingParam: pricing, InstallMode: assigned.InstallMode, RemoveOnUnassign: assigned.RemoveOnUnassign, RemoveOnUnenrol: assigned.RemoveOnUnenrol}
				if actual, err = json.Marshal(map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "AppStoreAssignment", "key": m.ResourceKey, "desiredState": "present", "spec": spec}); err != nil {
					return err
				}
			}
			m.CompareActual(actual, desired)
			assigned.Ownership, assigned.OwnedAssignmentID = &m, id
		}
	}
	return rows.Err()
}
