package pkgcatalogue

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
)

// ValidAssignmentPolicy reports whether the console would accept the mode,
// timing and minimum macOS of an input, before anything it names is read.
func ValidAssignmentPolicy(input AssignmentInput) bool {
	limits, err := LimitsV1()
	return err == nil && validAssignmentPolicy(input, limits)
}

func applyActor(ctx context.Context, by codeownership.ApplyActor) (context.Context, actor) {
	return by.Attribute(ctx), actor{user: by.UserID, session: by.SessionID, token: by.TokenID, apply: &by}
}

// ApplyGroupAssignmentTx sets a group's assignment for a fleet configuration
// apply with the console's own writer, in the caller's transaction. A different
// live assignment of the item to that group is withdrawn and replaced.
func (s *Service) ApplyGroupAssignmentTx(ctx context.Context, tx pgx.Tx, by codeownership.ApplyActor, itemID uuid.UUID, input AssignmentInput) (uuid.UUID, error) {
	if s == nil || tx == nil || !by.Valid() || input.TargetKind != "group" {
		return uuid.Nil, ErrInvalid
	}
	checked, err := checkAssignment(itemID, input)
	if err != nil {
		return uuid.Nil, err
	}
	ctx, who := applyActor(ctx, by)
	now, err := who.requireFresh(ctx, tx)
	if err != nil {
		return uuid.Nil, err
	}
	assignment, _, err := s.setAssignment(ctx, tx, who, now, itemID, checked)
	if err != nil {
		return uuid.Nil, err
	}
	return canonicalid.Read(assignment.ID)
}

// WithdrawGroupAssignmentTx withdraws an assignment for an apply. One already
// withdrawn is left as it is.
func (s *Service) WithdrawGroupAssignmentTx(ctx context.Context, tx pgx.Tx, by codeownership.ApplyActor, itemID, assignmentID uuid.UUID) error {
	if s == nil || tx == nil || !by.Valid() || itemID == uuid.Nil || assignmentID == uuid.Nil {
		return ErrInvalid
	}
	ctx, who := applyActor(ctx, by)
	now, err := who.requireFresh(ctx, tx)
	if err != nil {
		return err
	}
	_, err = s.withdrawAssignment(ctx, tx, who, now, itemID, assignmentID)
	return err
}

// refuseCodeOwned refuses a console or agent change to an assignment an apply
// owns. The caller holds the item lock. Only a group's assignment can be owned.
func refuseCodeOwned(ctx context.Context, tx pgx.Tx, assignment Assignment) error {
	if assignment.TargetKind != "group" {
		return nil
	}
	return codeownership.RequireBrowserMutableTx(ctx, tx, codeownership.PackageAssignment, uuid.MustParse(assignment.ID))
}

// attachAssignmentOwnership adds ownership and drift to the owned assignments
// in this page. One that Git could not describe has unknown drift. A requirement
// left on a retired entry is not the one Git names, so it counts as missing.
func attachAssignmentOwnership(ctx context.Context, tx pgx.Tx, items []Assignment) error {
	ids := make([]string, 0, len(items))
	index := make(map[string]int, len(items))
	for i, item := range items {
		if item.TargetKind == "group" && item.WithdrawnAt == nil {
			ids, index[item.ID] = append(ids, item.ID), i
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT a.id::text,o.state,k.resource_key,r.source_revision,encode(r.bundle_digest,'hex'),r.id::text,r.token_id::text,r.minted_by_user_id::text,u.display_name,r.applied_at,o.version,o.desired,
	grp.resource_key,i.installer_identifier,coalesce(encode(v.package_sha256,'hex'),''),coalesce(CASE WHEN p.retired_at IS NULL THEN p.installer_identifier END,'')
FROM mdm_package_catalogue_assignments a
JOIN fleet_config_resource_keys k ON k.resource_class='package_assignment' AND k.resource_id=a.id
JOIN fleet_config_resource_ownership o USING(resource_key)
JOIN fleet_config_apply_receipts r ON r.id=o.receipt_id
JOIN users u ON u.id=r.minted_by_user_id
JOIN mdm_package_catalogue_items i ON i.id=a.item_id
LEFT JOIN mdm_package_catalogue_revisions v ON v.id=a.revision_id
LEFT JOIN mdm_package_catalogue_items p ON p.id=a.prerequisite_item_id
LEFT JOIN fleet_config_resource_keys grp ON grp.resource_class='group' AND grp.resource_id=a.group_id
WHERE a.id=ANY($1::uuid[])`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, userID, installer, digest, prerequisite string
		var tokenID, userName, groupKey *string
		var desired []byte
		m := codeownership.Metadata{}
		if err := rows.Scan(&id, &m.State, &m.ResourceKey, &m.SourceRevision, &m.BundleDigest, &m.ReceiptID, &tokenID, &userID, &userName, &m.LastApply, &m.Version, &desired,
			&groupKey, &installer, &digest, &prerequisite); err != nil {
			return err
		}
		m.AppliedBy(tokenID, userID, userName)
		item := &items[index[id]]
		var actual []byte
		if groupKey != nil {
			spec := GroupAssignmentDocument{GroupKey: *groupKey, InstallerIdentifier: installer, VersionPolicy: item.VersionPolicy, ContentDigest: digest, Mode: item.Mode,
				ReleaseDelayDays: item.ReleaseDelayDays, DeadlineDays: item.DeadlineDays, MinimumOSVersion: item.MinimumOSVersion, PrerequisiteInstallerIdentifier: prerequisite}
			if actual, err = json.Marshal(map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "PackageAssignment", "key": m.ResourceKey, "desiredState": "present", "spec": spec}); err != nil {
				return err
			}
		}
		m.CompareActual(actual, desired)
		item.Ownership = &m
	}
	return rows.Err()
}

// GroupAssignmentDocument names a group's assignment by what is the same on
// every installation: the installer identifier and the package's SHA-256.
// GroupKey is the group's key in Git.
type GroupAssignmentDocument struct {
	GroupKey                        string `json:"groupKey"`
	InstallerIdentifier             string `json:"installerIdentifier"`
	VersionPolicy                   string `json:"versionPolicy"`
	ContentDigest                   string `json:"contentDigest,omitempty"`
	Mode                            string `json:"mode"`
	ReleaseDelayDays                int    `json:"releaseDelayDays,omitempty"`
	DeadlineDays                    int    `json:"deadlineDays,omitempty"`
	MinimumOSVersion                string `json:"minimumOsVersion,omitempty"`
	PrerequisiteInstallerIdentifier string `json:"prerequisiteInstallerIdentifier,omitempty"`
}
