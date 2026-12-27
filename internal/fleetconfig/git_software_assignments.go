package fleetconfig

import (
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// Which catalogue package or App Store app each group receives. An assignment
// names what is the same on every installation. The package file, the Apps and
// Books location and its licences belong to the installation.
const (
	gitPackageAssignment  = "PackageAssignment"
	gitAppStoreAssignment = "AppStoreAssignment"

	packageDependency  = "PackageAssignmentTarget"
	appStoreDependency = "AppStoreAssignmentTarget"
)

type (
	gitPackageSpec  = pkgcatalogue.GroupAssignmentDocument
	gitAppStoreSpec = appsbooks.GroupAssignmentDocument
)

var adamIDPattern = regexp.MustCompile(`^[1-9][0-9]*$`)

func softwareKind(kind string) bool {
	return kind == gitPackageAssignment || kind == gitAppStoreAssignment
}

// softwareTarget is what one of these assignments names on this installation.
type softwareTarget struct {
	// groupID is nil for a group that the same plan creates.
	groupID uuid.UUID
	// targetID is the catalogue item, or the Apps and Books location.
	targetID                   uuid.UUID
	revisionID, prerequisiteID uuid.UUID
}

func softwareRefusal(kind, key, cause string) error {
	label := "Package assignment "
	if kind == gitAppStoreAssignment {
		label = "App Store assignment "
	}
	return GitReferenceRefusal{cause: label + key + ": " + cause}
}

func canonicalPackageAssignment(v any) (gitPackageSpec, error) {
	fields, err := object(v, []string{"groupKey", "installerIdentifier", "versionPolicy"},
		"contentDigest", "mode", "releaseDelayDays", "deadlineDays", "minimumOsVersion", "prerequisiteInstallerIdentifier")
	var p gitPackageSpec
	if err != nil || decodeValue(fields, &p) != nil || !portableGitKey(p.GroupKey) || !trimmedText(p.InstallerIdentifier) {
		return gitPackageSpec{}, invalid()
	}
	if _, present := fields["mode"]; !present {
		p.Mode = pkgcatalogue.ModeRequired
	}
	switch p.VersionPolicy {
	case pkgcatalogue.PolicyFixed:
		if !digestPattern.MatchString(p.ContentDigest) {
			return gitPackageSpec{}, invalid()
		}
	case pkgcatalogue.PolicyFollowApproved:
		if p.ContentDigest != "" {
			return gitPackageSpec{}, invalid()
		}
	default:
		return gitPackageSpec{}, invalid()
	}
	if p.PrerequisiteInstallerIdentifier != "" && !trimmedText(p.PrerequisiteInstallerIdentifier) || !pkgcatalogue.ValidAssignmentPolicy(pkgcatalogue.AssignmentInput{
		Mode: p.Mode, ReleaseDelayDays: p.ReleaseDelayDays, DeadlineDays: p.DeadlineDays, MinimumOSVersion: p.MinimumOSVersion}) {
		return gitPackageSpec{}, invalid()
	}
	return p, nil
}

func canonicalAppStoreAssignment(v any) (gitAppStoreSpec, error) {
	fields, err := object(v, []string{"groupKey", "adamId", "pricingParam"}, "installMode", "removeOnUnassign", "removeOnUnenrol")
	var p gitAppStoreSpec
	if err != nil || decodeValue(fields, &p) != nil || !portableGitKey(p.GroupKey) || !adamIDPattern.MatchString(p.AdamID) || !trimmedText(p.PricingParam) {
		return gitAppStoreSpec{}, invalid()
	}
	if _, present := fields["installMode"]; !present {
		p.InstallMode = "required"
	}
	if p.InstallMode != "required" && p.InstallMode != "optional" {
		return gitAppStoreSpec{}, invalid()
	}
	return p, nil
}

func trimmedText(value string) bool { return value != "" && strings.TrimSpace(value) == value }

// boundSoftware is the assignment a key is bound to, or was until its withdrawal.
type boundSoftware struct {
	group, target uuid.UUID
	withdrawn     bool
	revision      int64
	pkg           gitPackageSpec
	app           gitAppStoreSpec
	// prerequisite is the catalogue entry this package needs first, or nil.
	prerequisite uuid.UUID
}

// loadSoftware adds the package and App Store assignments bound to keys and
// resolves the ones this bundle declares. As for profiles, a complete scope
// covers only declared assignments.
func (loader PostgresLoader) loadSoftware(ctx context.Context, q Queryer, snapshot *Snapshot, keys persistedKeys, adopting map[string]bool, limits Limits) error {
	snapshot.software = map[string]softwareTarget{}
	groups := softwareGroups{bound: map[string]uuid.UUID{}, declared: map[string]string{}}
	groupKeys := map[uuid.UUID]string{}
	for identity, key := range keys {
		if id, ok := strings.CutPrefix(identity, "group\x00"); ok {
			parsed, err := canonicalid.Read(id)
			if err != nil {
				return failure("unavailable")
			}
			groups.bound[key], groupKeys[parsed] = parsed, key
		}
	}
	for _, d := range loader.Documents {
		if resourceClass(d.Resource.Kind) == "group" {
			groups.declared[d.Resource.Key] = d.Resource.DesiredState
		}
	}
	adoptable := []AdoptableGroup{}
	for _, kind := range []string{gitPackageAssignment, gitAppStoreAssignment} {
		declared, desired := map[string]bool{}, map[string]Resource{}
		for _, d := range loader.Documents {
			if d.Resource.Kind != kind {
				continue
			}
			declared[d.Resource.Key] = true
			if d.Resource.DesiredState == "present" {
				desired[d.Resource.Key] = d.Resource
			}
		}
		bound, err := keys.bound(resourceClass(kind), kind, snapshot.Scope, declared)
		if err != nil {
			return err
		}
		live, err := readBoundSoftware(ctx, q, kind, slices.Collect(maps.Values(bound)))
		if err != nil {
			return err
		}
		for _, key := range slices.Sorted(maps.Keys(bound)) {
			row, found := live[bound[key]]
			if found && row.withdrawn && !declared[key] {
				continue
			}
			if !found || groupKeys[row.group] == "" {
				return softwareRefusal(kind, key, "this key belongs to an assignment whose group Git cannot name here. Use a new key")
			}
			row.pkg.GroupKey, row.app.GroupKey = groupKeys[row.group], groupKeys[row.group]
			if want, ok := desired[key]; ok {
				same, err := row.sameSlot(want)
				if err != nil {
					return err
				}
				if !same {
					return softwareRefusal(kind, key, "this key belongs to another group or item here. Use a new key")
				}
			}
			resource, err := canonicalLive(kind, key, uint64(row.revision), key, row.spec(kind), limits) // #nosec G115 -- the count includes the row itself.
			if err != nil {
				return err
			}
			resource.ID, resource.adopting, resource.withdrawn = bound[key].String(), adopting[bound[key].String()], row.withdrawn
			snapshot.Resources = append(snapshot.Resources, resource)
			if loader.Documents == nil {
				// Export plans its own output, so its live assignments are desired too.
				document, err := resourceFromBytes(resource.Canonical)
				if err != nil {
					return failure("unavailable")
				}
				desired[key] = document
			}
		}
		for _, key := range slices.Sorted(maps.Keys(desired)) {
			target, free, err := resolveSoftware(ctx, q, key, desired[key], groups, bound[key])
			if err != nil {
				return err
			}
			if row, found := live[bound[key]]; found && kind == gitPackageAssignment && !row.withdrawn && row.target != target.targetID {
				return softwareRefusal(kind, key, "this key belongs to an assignment of a retired catalogue entry. Use a new key, and set this one to absent")
			}
			// A requirement is a setting of the assignment and not part of its key, so
			// one left on a retired entry is moved like any other change. An export
			// only names it.
			if row, found := live[bound[key]]; found && loader.Documents != nil && !row.withdrawn && row.needsRetired(desired[key], target) {
				snapshot.note(key, NoteRequirementAddedAgain)
			}
			if free != nil {
				adoptable = append(adoptable, *free)
				continue
			}
			if err := target.observe(snapshot, kind, key); err != nil {
				return err
			}
		}
	}
	if len(adoptable) > 0 {
		return GitReferenceRefusal{cause: "Assignment " + adoptable[0].Key + ": this group already has " + adoptable[0].Name + ". Adopt that assignment, or withdraw it first.", adoptable: adoptable}
	}
	return nil
}

func (row boundSoftware) spec(kind string) any {
	if kind == gitPackageAssignment {
		return row.pkg
	}
	return row.app
}

// sameSlot reports whether a document still names the group and item or app
// that its key is bound to. A key never moves to another.
func (row boundSoftware) sameSlot(document Resource) (bool, error) {
	if document.Kind == gitPackageAssignment {
		var spec gitPackageSpec
		err := decodeSpec(document, &spec)
		return spec.GroupKey == row.pkg.GroupKey && spec.InstallerIdentifier == row.pkg.InstallerIdentifier, err
	}
	var spec gitAppStoreSpec
	err := decodeSpec(document, &spec)
	return spec.GroupKey == row.app.GroupKey && spec.AdamID == row.app.AdamID && spec.PricingParam == row.app.PricingParam, err
}

// needsRetired reports that a document names the package this assignment needs
// first as before, while the catalogue holds it as another entry now.
func (row boundSoftware) needsRetired(document Resource, target softwareTarget) bool {
	needs := row.pkg.PrerequisiteInstallerIdentifier
	if needs == "" || row.prerequisite == target.prerequisiteID {
		return false
	}
	var spec gitPackageSpec
	return decodeSpec(document, &spec) == nil && spec.PrerequisiteInstallerIdentifier == needs
}

// readBoundSoftware reads assignments by id. A row never changes, so the
// revision counts every start and end of an assignment in its place.
func readBoundSoftware(ctx context.Context, q Queryer, kind string, ids []uuid.UUID) (map[uuid.UUID]boundSoftware, error) {
	live := map[uuid.UUID]boundSoftware{}
	if len(ids) == 0 {
		return live, nil
	}
	var rows pgx.Rows
	var err error
	if kind == gitPackageAssignment {
		rows, err = q.Query(ctx, `SELECT a.id,a.group_id,a.item_id,a.withdrawn_at IS NOT NULL,
 (SELECT count(*)+count(s.withdrawn_at) FROM mdm_package_catalogue_assignments s WHERE s.item_id=a.item_id AND s.group_id=a.group_id),
 i.installer_identifier,a.version_policy,coalesce(encode(v.package_sha256,'hex'),''),a.mode,a.release_delay_days,a.deadline_days,coalesce(a.minimum_os_version,''),coalesce(p.installer_identifier,''),coalesce(p.id,'00000000-0000-0000-0000-000000000000')
FROM mdm_package_catalogue_assignments a JOIN mdm_package_catalogue_items i ON i.id=a.item_id
LEFT JOIN mdm_package_catalogue_revisions v ON v.id=a.revision_id
LEFT JOIN mdm_package_catalogue_items p ON p.id=a.prerequisite_item_id
WHERE a.id=ANY($1::uuid[]) AND a.group_id IS NOT NULL`, ids)
	} else {
		rows, err = q.Query(ctx, `SELECT a.id,a.group_id,a.unit_id,a.removed_at IS NOT NULL,
 (SELECT count(*)+count(s.removed_at) FROM mdm_apps_books_group_assignments s WHERE (s.unit_id,s.adam_id,s.pricing_param,s.group_id)=(a.unit_id,a.adam_id,a.pricing_param,a.group_id)),
 a.adam_id,a.pricing_param,a.install_mode,a.remove_on_unassign,a.remove_on_unenroll
FROM mdm_apps_books_group_assignments a WHERE a.id=ANY($1::uuid[])`, ids)
	}
	if err != nil {
		return nil, failure("unavailable")
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var row boundSoftware
		into := []any{&id, &row.group, &row.target, &row.withdrawn, &row.revision}
		if p := &row.pkg; kind == gitPackageAssignment {
			into = append(into, &p.InstallerIdentifier, &p.VersionPolicy, &p.ContentDigest, &p.Mode, &p.ReleaseDelayDays, &p.DeadlineDays, &p.MinimumOSVersion, &p.PrerequisiteInstallerIdentifier, &row.prerequisite)
		} else {
			into = append(into, &row.app.AdamID, &row.app.PricingParam, &row.app.InstallMode, &row.app.RemoveOnUnassign, &row.app.RemoveOnUnenrol)
		}
		if rows.Scan(into...) != nil {
			return nil, failure("unavailable")
		}
		live[id] = row
	}
	if rows.Err() != nil {
		return nil, failure("unavailable")
	}
	return live, nil
}

// softwareGroups are the group keys bound here and the ones this bundle declares.
type softwareGroups struct {
	bound    map[string]uuid.UUID
	declared map[string]string
}

// resolve returns nil for a group that the same plan creates: the group is
// written first, so refusing it would leave no way to add both together.
func (groups softwareGroups) resolve(kind, key, groupKey string) (uuid.UUID, error) {
	id, bound := groups.bound[groupKey]
	switch {
	case groups.declared[groupKey] == "absent":
		return uuid.Nil, softwareRefusal(kind, key, "Git removes the group "+groupKey+" in the same change")
	case !bound && groups.declared[groupKey] == "":
		return uuid.Nil, softwareRefusal(kind, key, "no group here has the key "+groupKey)
	default:
		return id, nil
	}
}

// resolveSoftware finds what a document names here, or says why it is missing.
// The second result is an assignment that has to be adopted first.
func resolveSoftware(ctx context.Context, q Queryer, key string, document Resource, groups softwareGroups, bound uuid.UUID) (softwareTarget, *AdoptableGroup, error) {
	var target softwareTarget
	var slot assignmentClaim
	var active bool
	var err error
	kind, name := document.Kind, ""
	if kind == gitPackageAssignment {
		var spec gitPackageSpec
		if err := decodeSpec(document, &spec); err != nil {
			return target, nil, err
		}
		if target.groupID, err = groups.resolve(kind, key, spec.GroupKey); err != nil {
			return target, nil, err
		}
		if name, err = target.resolvePackage(ctx, q, key, spec); err != nil {
			return target, nil, err
		}
		if target.groupID != uuid.Nil {
			err = q.QueryRow(ctx, `SELECT a.id,coalesce(k.resource_key,''),a.withdrawn_at IS NULL FROM mdm_package_catalogue_assignments a
LEFT JOIN fleet_config_resource_keys k ON k.resource_class='package_assignment' AND k.resource_id=a.id
WHERE a.item_id=$1 AND a.group_id=$2 ORDER BY a.withdrawn_at IS NULL DESC,a.created_at DESC,k.resource_key LIMIT 1`, target.targetID, target.groupID).Scan(&slot.id, &slot.key, &active)
		}
	} else {
		var spec gitAppStoreSpec
		if err := decodeSpec(document, &spec); err != nil {
			return target, nil, err
		}
		if target.groupID, err = groups.resolve(kind, key, spec.GroupKey); err != nil {
			return target, nil, err
		}
		if target.targetID, err = locateApp(ctx, q, key, bound, target.groupID, spec); err != nil {
			return target, nil, err
		}
		name = "App Store app " + spec.AdamID
		if target.groupID != uuid.Nil {
			err = q.QueryRow(ctx, `SELECT a.id,coalesce(k.resource_key,''),a.removed_at IS NULL FROM mdm_apps_books_group_assignments a
LEFT JOIN fleet_config_resource_keys k ON k.resource_class='app_store_assignment' AND k.resource_id=a.id
WHERE (a.unit_id,a.adam_id,a.pricing_param,a.group_id)=($1,$2,$3,$4) ORDER BY a.removed_at IS NULL DESC,a.assigned_at DESC,k.resource_key LIMIT 1`, target.targetID, spec.AdamID, spec.PricingParam, target.groupID).Scan(&slot.id, &slot.key, &active)
		}
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return target, nil, failure("unavailable")
	case slot.id == bound:
	case slot.key != "":
		return target, nil, softwareRefusal(kind, key, "this group already has it under the key "+slot.key)
	case active:
		return target, &AdoptableGroup{Key: key, Name: name}, nil
	}
	return target, nil, nil
}

// resolvePackage finds the item, revision and prerequisite, and returns the
// item's name. Only a route that an assignment installs is accepted: a Mac
// managed another way waits for its own review in the console.
func (target *softwareTarget) resolvePackage(ctx context.Context, q Queryer, key string, spec gitPackageSpec) (string, error) {
	refuse := func(cause string) (string, error) { return "", softwareRefusal(gitPackageAssignment, key, cause) }
	var name, route string
	// Only a live entry holds an installer identifier: a package retired and
	// added again leaves the retired entry behind with the same one.
	err := q.QueryRow(ctx, `SELECT id,display_name,delivery_route FROM mdm_package_catalogue_items WHERE installer_identifier=$1 AND retired_at IS NULL`, spec.InstallerIdentifier).Scan(&target.targetID, &name, &route)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return refuse("the package catalogue here has no " + spec.InstallerIdentifier + ". Add the package first")
	case err != nil:
		return "", failure("unavailable")
	case route != pkgcatalogue.RouteCommand:
		return refuse(spec.InstallerIdentifier + " is not installed by group assignment here. Manage its delivery in the console")
	}
	if spec.VersionPolicy == pkgcatalogue.PolicyFixed {
		var approved, retired bool
		err := q.QueryRow(ctx, `SELECT id,approved_at IS NOT NULL,retired_at IS NOT NULL FROM mdm_package_catalogue_revisions WHERE item_id=$1 AND package_sha256=decode($2,'hex')`, target.targetID, spec.ContentDigest).Scan(&target.revisionID, &approved, &retired)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return refuse("this revision of " + spec.InstallerIdentifier + " is not in the package catalogue here")
		case err != nil:
			return "", failure("unavailable")
		case retired:
			return refuse("this revision of " + spec.InstallerIdentifier + " has been retired here")
		case !approved:
			return refuse("this revision of " + spec.InstallerIdentifier + " is not approved here")
		}
	}
	if spec.PrerequisiteInstallerIdentifier == "" {
		return name, nil
	}
	if spec.PrerequisiteInstallerIdentifier == spec.InstallerIdentifier {
		return refuse("a package cannot need itself")
	}
	err = q.QueryRow(ctx, `SELECT id FROM mdm_package_catalogue_items
 WHERE installer_identifier=$1 AND retired_at IS NULL AND delivery_route <> 'definitions'`, spec.PrerequisiteInstallerIdentifier).Scan(&target.prerequisiteID)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse("the package catalogue here has no " + spec.PrerequisiteInstallerIdentifier + ", which it needs first")
	}
	if err != nil {
		return "", failure("unavailable")
	}
	return name, nil
}

// locateApp finds the Apps and Books location that holds the app. Git does not
// name one. With several, the key's own assignment or the group's only live one
// decides; otherwise a person has to choose.
func locateApp(ctx context.Context, q Queryer, key string, bound, groupID uuid.UUID, spec gitAppStoreSpec) (uuid.UUID, error) {
	rows, err := q.Query(ctx, `SELECT o.unit_id,
 EXISTS(SELECT 1 FROM mdm_apps_books_group_assignments a WHERE a.id=$3 AND a.unit_id=o.unit_id),
 EXISTS(SELECT 1 FROM mdm_apps_books_group_assignments a WHERE (a.unit_id,a.adam_id,a.pricing_param,a.group_id)=(o.unit_id,$1,$2,$4) AND a.removed_at IS NULL)
FROM mdm_apps_books_catalogue_asset_observations o JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=o.snapshot_id
WHERE r.adam_id=$1 AND r.pricing_param=$2 ORDER BY o.unit_id`, spec.AdamID, spec.PricingParam, bound, groupID)
	if err != nil {
		return uuid.Nil, failure("unavailable")
	}
	defer rows.Close()
	all, assigned := []uuid.UUID{}, []uuid.UUID{}
	own := uuid.Nil
	for rows.Next() {
		var unit uuid.UUID
		var isBound, live bool
		if rows.Scan(&unit, &isBound, &live) != nil {
			return uuid.Nil, failure("unavailable")
		}
		all = append(all, unit)
		if live {
			assigned = append(assigned, unit)
		}
		if isBound {
			own = unit
		}
	}
	if rows.Err() != nil {
		return uuid.Nil, failure("unavailable")
	}
	switch {
	case bound != uuid.Nil && own == uuid.Nil, len(all) == 0:
		return uuid.Nil, softwareRefusal(gitAppStoreAssignment, key, "no Apps and Books location here has app "+spec.AdamID+" with licence type "+spec.PricingParam)
	case bound != uuid.Nil:
		return own, nil
	case len(all) == 1:
		return all[0], nil
	case len(assigned) == 1:
		return assigned[0], nil
	default:
		return uuid.Nil, softwareRefusal(gitAppStoreAssignment, key, "more than one Apps and Books location here has this app. Assign it to the group in the console, then adopt that assignment")
	}
}

type softwareObservation struct {
	GroupID        string `json:"groupId,omitempty"`
	TargetID       string `json:"targetId"`
	RevisionID     string `json:"revisionId,omitempty"`
	PrerequisiteID string `json:"prerequisiteId,omitempty"`
}

// observe binds the resolved target to the snapshot, so that a plan goes stale
// when any part of it is replaced.
func (target softwareTarget) observe(snapshot *Snapshot, kind, key string) error {
	optional := func(id uuid.UUID) string {
		if id == uuid.Nil {
			return ""
		}
		return id.String()
	}
	raw, err := CanonicalJSON(softwareObservation{GroupID: optional(target.groupID), TargetID: target.targetID.String(), RevisionID: optional(target.revisionID), PrerequisiteID: optional(target.prerequisiteID)})
	if err != nil {
		return err
	}
	revision := uint64(1)
	snapshot.Dependencies = append(snapshot.Dependencies, Observation{Class: "dependency", Kind: softwareDependency(kind), Key: key, Exists: true, ObservedRevision: &revision, CanonicalObservation: raw})
	snapshot.software[key] = target
	return nil
}

func softwareDependency(kind string) string {
	if kind == gitPackageAssignment {
		return packageDependency
	}
	return appStoreDependency
}

func validSoftwareObservation(raw []byte) bool {
	parsed, err := parseJSON(raw)
	if err != nil {
		return false
	}
	fields, err := object(parsed, []string{"targetId"}, "groupId", "revisionId", "prerequisiteId")
	var v softwareObservation
	if err != nil || decodeValue(fields, &v) != nil {
		return false
	}
	for _, id := range fields {
		if text, ok := id.(string); !ok || !canonicalid.Valid(text) {
			return false
		}
	}
	canonical, err := CanonicalJSON(v)
	return err == nil && string(canonical) == string(raw)
}

// resolveSoftwareAdoptions adds the assignments the requested keys adopt. It
// runs after the groups, because one request may adopt a group and its software.
func (layer gitLayer) resolveSoftwareAdoptions(ctx context.Context, q Queryer, keys []string, refs []AdoptRef) ([]AdoptRef, error) {
	groups := map[string]string{}
	for _, ref := range refs {
		groups[ref.Key] = ref.identity(layer[ref.Key].Resource.Kind)
	}
	for _, key := range keys {
		document := layer[key].Resource
		if !softwareKind(document.Kind) {
			continue
		}
		var rows pgx.Rows
		var err error
		if document.Kind == gitPackageAssignment {
			var spec gitPackageSpec
			if err := decodeSpec(document, &spec); err != nil {
				return nil, err
			}
			rows, err = q.Query(ctx, `SELECT a.id FROM mdm_package_catalogue_assignments a JOIN mdm_package_catalogue_items i ON i.id=a.item_id
WHERE i.installer_identifier=$3 AND i.retired_at IS NULL AND a.withdrawn_at IS NULL
 AND a.group_id=coalesce(nullif($2,'')::uuid,(SELECT k.resource_id FROM fleet_config_resource_keys k WHERE k.resource_class='group' AND k.resource_key=$1))
 AND NOT EXISTS (SELECT 1 FROM fleet_config_resource_keys k WHERE k.resource_class='package_assignment' AND k.resource_id=a.id) LIMIT 2`, spec.GroupKey, groups[spec.GroupKey], spec.InstallerIdentifier)
		} else {
			var spec gitAppStoreSpec
			if err := decodeSpec(document, &spec); err != nil {
				return nil, err
			}
			rows, err = q.Query(ctx, `SELECT a.id FROM mdm_apps_books_group_assignments a
WHERE a.adam_id=$3 AND a.pricing_param=$4 AND a.removed_at IS NULL
 AND a.group_id=coalesce(nullif($2,'')::uuid,(SELECT k.resource_id FROM fleet_config_resource_keys k WHERE k.resource_class='group' AND k.resource_key=$1))
 AND NOT EXISTS (SELECT 1 FROM fleet_config_resource_keys k WHERE k.resource_class='app_store_assignment' AND k.resource_id=a.id) LIMIT 2`, spec.GroupKey, groups[spec.GroupKey], spec.AdamID, spec.PricingParam)
		}
		if err != nil {
			return nil, failure("unavailable")
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return nil, failure("unavailable")
		}
		if len(ids) != 1 {
			return nil, softwareRefusal(document.Kind, key, "no assignment of it to this group is free to adopt. Prepare the plan again")
		}
		refs = append(refs, AdoptRef{Key: key, From: importedKey(document.Kind, ids[0].String())})
	}
	return refs, nil
}

// GitAssignmentEffect is the reach of one package or App Store assignment that a
// plan changes. It is a reading of this installation, not part of the plan.
type GitAssignmentEffect struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
	// Devices counts the group's members now, before any change this plan makes to
	// them. It is null for a group that the plan creates.
	Devices *int `json:"devices"`
	// LicencesShort is how many more licences those members need with every
	// assignment in the plan applied. It is null for a package, a withdrawal or an unknown count.
	LicencesShort *int `json:"licencesShort"`
}

// groupDevicesSQL counts the enrolled devices of a group's current members, on
// any of the named platforms. No name means every platform.
const groupDevicesSQL = `WITH groups AS (SELECT id,current_revision FROM device_groups WHERE id=$1)
SELECT count(*) FROM (` + appconfig.AssignmentMembersSQL + `) m JOIN mdm_enrolments e ON e.id=m.enrolment_id
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND (cardinality($2::text[])=0 OR d.platform=ANY($2::text[]))`

// softwareEffects counts the devices each changed assignment reaches, and the
// licences an app lacks. It never asks Apple and never changes a licence.
func softwareEffects(ctx context.Context, q Queryer, plan Plan, refs []AdoptRef) ([]GitAssignmentEffect, error) {
	kinds := map[string]string{}
	for _, entry := range plan.Entries {
		kinds[entry.Key] = entry.Kind
	}
	adopted := map[string]uuid.UUID{}
	for _, ref := range refs {
		if id, err := canonicalid.Read(ref.identity(kinds[ref.Key])); err == nil {
			adopted[ref.Key] = id
		}
	}
	// identify finds what a key is bound to, or is about to adopt.
	identify := func(class, key string) (uuid.UUID, error) {
		if id, ok := adopted[key]; ok {
			return id, nil
		}
		var id uuid.UUID
		err := q.QueryRow(ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class=$1 AND resource_key=$2`, class, key).Scan(&id)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, failure("unavailable")
		}
		return id, nil
	}
	type app struct {
		unit  uuid.UUID
		asset appsbooks.Asset
	}
	type change struct {
		effect   int
		app      app
		group    uuid.UUID
		withdraw bool
	}
	effects, changes := []GitAssignmentEffect{}, []change{}
	for _, entry := range plan.Entries {
		if !softwareKind(entry.Kind) || entry.Action == "noop" || entry.Action == "unmanaged" {
			continue
		}
		withdraw := entry.Action == "delete"
		raw := entry.After
		if withdraw {
			raw = entry.Before
		}
		document, err := resourceFromBytes(raw)
		if err != nil {
			return nil, failure("unavailable")
		}
		var groupKey string
		var spec gitAppStoreSpec
		if entry.Kind == gitPackageAssignment {
			var pkg gitPackageSpec
			err = decodeSpec(document, &pkg)
			groupKey = pkg.GroupKey
		} else {
			err = decodeSpec(document, &spec)
			groupKey = spec.GroupKey
		}
		if err != nil {
			return nil, err
		}
		group, err := identify("group", groupKey)
		if err != nil {
			return nil, err
		}
		located := app{asset: appsbooks.Asset{AdamID: spec.AdamID, PricingParam: spec.PricingParam}}
		platforms := []string{"macos"}
		if entry.Kind == gitAppStoreAssignment {
			bound, err := identify(codeownership.AppStoreAssignment, entry.Key)
			if err != nil {
				return nil, err
			}
			if withdraw {
				// The app may have left the location since. Its assignment still names it.
				err = q.QueryRow(ctx, `SELECT unit_id FROM mdm_apps_books_group_assignments WHERE id=$1`, bound).Scan(&located.unit)
			} else {
				located.unit, err = locateApp(ctx, q, entry.Key, bound, group, spec)
			}
			if err != nil {
				return nil, failure("unavailable")
			}
			if q.QueryRow(ctx, `SELECT coalesce((SELECT array_agg(lower(name)) FROM mdm_apps_books_catalogue_asset_observations o
 JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=o.snapshot_id CROSS JOIN LATERAL unnest(r.supported_platforms) name
 WHERE (o.unit_id,r.adam_id,r.pricing_param)=($1,$2,$3)),'{}')`, located.unit, spec.AdamID, spec.PricingParam).Scan(&platforms) != nil {
				return nil, failure("unavailable")
			}
			changes = append(changes, change{effect: len(effects), app: located, group: group, withdraw: withdraw})
		}
		effect := GitAssignmentEffect{Kind: entry.Kind, Key: entry.Key}
		if group != uuid.Nil {
			var devices int
			if q.QueryRow(ctx, groupDevicesSQL, group, platforms).Scan(&devices) != nil {
				return nil, failure("unavailable")
			}
			effect.Devices = &devices
		}
		effects = append(effects, effect)
	}
	shortfalls := map[app]*int{}
	for _, item := range changes {
		if item.withdraw {
			continue
		}
		if _, counted := shortfalls[item.app]; !counted {
			var withdrawn, holders []uuid.UUID
			for _, other := range changes {
				if other.app == item.app && other.withdraw {
					withdrawn = append(withdrawn, other.group)
				}
			}
			rows, err := q.Query(ctx, `SELECT group_id FROM mdm_apps_books_group_assignments
 WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3) AND removed_at IS NULL AND group_id<>ALL($4::uuid[])`, item.app.unit, item.app.asset.AdamID, item.app.asset.PricingParam, append([]uuid.UUID{}, withdrawn...))
			if err != nil {
				return nil, failure("unavailable")
			}
			if holders, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID]); err != nil {
				return nil, failure("unavailable")
			}
			for _, other := range changes {
				if other.app == item.app && !other.withdraw && other.group != uuid.Nil {
					holders = append(holders, other.group)
				}
			}
			if shortfalls[item.app], err = appsbooks.ReadLicenceShortfall(ctx, q, item.app.unit, item.app.asset, holders); err != nil {
				return nil, failure("unavailable")
			}
		}
		effects[item.effect].LicencesShort = shortfalls[item.app]
	}
	return effects, nil
}

// softwareWithdrawalExits finds the devices that may lose an app this bundle
// withdraws, so that lockAppRemovals can lock them.
func (service *ApplyService) softwareWithdrawalExits(ctx context.Context, tx pgx.Tx, bundle ValidatedBundle) ([]appsbooks.StaticGroupExit, error) {
	keys := []string{}
	for _, d := range bundle.Documents {
		if d.Resource.Kind == gitAppStoreAssignment && d.Resource.DesiredState == "absent" {
			keys = append(keys, d.Resource.Key)
		}
	}
	if len(keys) == 0 || service.apps == nil {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class='app_store_assignment' AND resource_key=ANY($1::text[]) ORDER BY resource_id`, keys)
	if err != nil {
		return nil, transactionFailure(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, transactionFailure(err)
	}
	found, err := appsbooks.ReadWithdrawnExits(ctx, tx, ids)
	if err != nil {
		return nil, transactionFailure(err)
	}
	exits := make([]appsbooks.StaticGroupExit, len(found))
	for i, exit := range found {
		exits[i] = exit.StaticGroupExit
	}
	return exits, nil
}

// lockSoftware locks what these assignments depend on in the console's order:
// items, then locations, and the assignments last.
// An assignment this apply adopts has no key yet, so its id names it.
func lockSoftware(ctx context.Context, tx pgx.Tx, bundle ValidatedBundle) error {
	keys, installers, packages, apps := []string{}, []string{}, false, false
	for _, d := range bundle.Documents {
		if !softwareKind(d.Resource.Kind) {
			continue
		}
		keys = append(keys, d.Resource.Key)
		if d.Resource.Kind == gitAppStoreAssignment {
			apps = true
			continue
		}
		packages = true
		if d.Resource.DesiredState != "present" {
			continue
		}
		var spec gitPackageSpec
		if err := decodeSpec(d.Resource, &spec); err != nil {
			return err
		}
		installers = append(installers, spec.InstallerIdentifier, spec.PrerequisiteInstallerIdentifier)
	}
	adopted := adoptedIDs(bundle, softwareKind)
	if packages {
		if _, err := tx.Exec(ctx, `SELECT id FROM mdm_package_catalogue_items WHERE installer_identifier=ANY($1::text[]) OR id IN (
 SELECT a.item_id FROM mdm_package_catalogue_assignments a JOIN fleet_config_resource_keys k ON k.resource_class='package_assignment' AND k.resource_id=a.id
 WHERE k.resource_key=ANY($2::text[])) OR id IN (SELECT item_id FROM mdm_package_catalogue_assignments WHERE id=ANY($3::uuid[])) ORDER BY id FOR UPDATE`, installers, keys, adopted); err != nil {
			return transactionFailure(err)
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM mdm_package_catalogue_assignments WHERE id IN (
 SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class='package_assignment' AND resource_key=ANY($1::text[])) OR id=ANY($2::uuid[]) ORDER BY id FOR UPDATE`, keys, adopted); err != nil {
			return transactionFailure(err)
		}
	}
	if apps {
		// The licence reconciler locks a location before the groups it reads.
		if _, err := tx.Exec(ctx, `SELECT id FROM mdm_apps_books_units ORDER BY id FOR UPDATE`); err != nil {
			return transactionFailure(err)
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM mdm_apps_books_group_assignments WHERE id IN (
 SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class='app_store_assignment' AND resource_key=ANY($1::text[])) OR id=ANY($2::uuid[]) ORDER BY id FOR UPDATE`, keys, adopted); err != nil {
			return transactionFailure(err)
		}
	}
	return nil
}

// applySoftware writes one assignment through the console's own service and
// returns its new id. A change replaces the row, and its key follows.
func (service *ApplyService) applySoftware(ctx context.Context, tx pgx.Tx, write applyWrite, resource Resource) (string, error) {
	target, ok := write.software[resource.Key]
	if !ok {
		return "", failure("unavailable")
	}
	by := codeownership.ApplyActor{UserID: write.actor, SessionID: write.session, TokenID: write.token, TokenUseID: write.use}
	group := func(key string) (uuid.UUID, error) {
		if target.groupID != uuid.Nil {
			return target.groupID, nil
		}
		// This apply has just written the group and its key.
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class='group' AND resource_key=$1`, key).Scan(&id); err != nil {
			return uuid.Nil, transactionFailure(err)
		}
		return id, nil
	}
	if resource.Kind == gitPackageAssignment {
		if service.packages == nil {
			return "", softwareRefusal(resource.Kind, resource.Key, "device management is not configured here")
		}
		var spec gitPackageSpec
		if err := decodeSpec(resource, &spec); err != nil {
			return "", err
		}
		groupID, err := group(spec.GroupKey)
		if err != nil {
			return "", err
		}
		input := pkgcatalogue.AssignmentInput{TargetKind: "group", TargetID: groupID.String(), VersionPolicy: spec.VersionPolicy, Mode: spec.Mode,
			ReleaseDelayDays: spec.ReleaseDelayDays, DeadlineDays: spec.DeadlineDays, MinimumOSVersion: spec.MinimumOSVersion}
		if target.revisionID != uuid.Nil {
			input.RevisionID = target.revisionID.String()
		}
		if target.prerequisiteID != uuid.Nil {
			input.PrerequisiteItemID = target.prerequisiteID.String()
		}
		id, err := service.packages.ApplyGroupAssignmentTx(ctx, tx, by, target.targetID, input)
		if err != nil {
			return "", packageFailure(resource.Key, err)
		}
		return id.String(), nil
	}
	if service.apps == nil {
		return "", softwareRefusal(resource.Kind, resource.Key, "device management is not configured here")
	}
	var spec gitAppStoreSpec
	if err := decodeSpec(resource, &spec); err != nil {
		return "", err
	}
	groupID, err := group(spec.GroupKey)
	if err != nil {
		return "", err
	}
	id, err := service.apps.ApplyGroupAssignmentTx(ctx, tx, appsbooks.GroupAssignmentTx{Actor: by, UnitID: target.targetID, GroupID: groupID,
		Asset: appsbooks.Asset{AdamID: spec.AdamID, PricingParam: spec.PricingParam}, InstallMode: spec.InstallMode, RemoveOnUnassign: spec.RemoveOnUnassign, RemoveOnUnenrol: spec.RemoveOnUnenrol})
	if err != nil {
		return "", appStoreFailure(resource.Key, err)
	}
	return id.String(), nil
}

// checkPrerequisites refuses a loop among the requirements this apply leaves
// behind. It runs after every write and withdrawal, so that one plan may
// reverse a requirement. lockConsoleValues keeps the console's writers out.
func checkPrerequisites(ctx context.Context, tx pgx.Tx, software map[string]softwareTarget, executed []executedMutation) error {
	for _, mutation := range executed {
		if mutation.entry.Kind != gitPackageAssignment || mutation.entry.Action == "delete" {
			continue
		}
		target := software[mutation.entry.Key]
		if target.prerequisiteID == uuid.Nil {
			continue
		}
		if err := pkgcatalogue.CheckPrerequisiteTx(ctx, tx, target.targetID, target.prerequisiteID); err != nil {
			return packageFailure(mutation.entry.Key, err)
		}
	}
	return nil
}

// withdrawSoftware withdraws every assignment the plan deletes and gives up
// its key. The assignment stays in the console's history. One the console has
// already withdrawn only gives up its key.
func (service *ApplyService) withdrawSoftware(ctx context.Context, tx pgx.Tx, write applyWrite, plan Plan, live map[string]LiveResource) error {
	by := codeownership.ApplyActor{UserID: write.actor, SessionID: write.session, TokenID: write.token, TokenUseID: write.use}
	apps, released := []uuid.UUID{}, []LiveResource{}
	for _, entry := range plan.Entries {
		if entry.Action != "delete" || !softwareKind(entry.Kind) {
			continue
		}
		resource, ok := live[entry.Key]
		if !ok || resource.Kind != entry.Kind {
			return failure("unavailable")
		}
		id, err := canonicalid.Read(resource.ID)
		if err != nil {
			return failure("unavailable")
		}
		if entry.Kind == gitAppStoreAssignment && service.apps == nil || entry.Kind == gitPackageAssignment && service.packages == nil {
			return softwareRefusal(entry.Kind, entry.Key, "device management is not configured here")
		}
		released = append(released, resource)
		if entry.Kind == gitAppStoreAssignment {
			apps = append(apps, id)
			continue
		}
		var item uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT item_id FROM mdm_package_catalogue_assignments WHERE id=$1`, id).Scan(&item); err != nil {
			return transactionFailure(err)
		}
		if err := service.packages.WithdrawGroupAssignmentTx(ctx, tx, by, item, id); err != nil {
			return packageFailure(entry.Key, err)
		}
	}
	if len(apps) > 0 {
		if err := service.apps.WithdrawGroupAssignmentsTx(ctx, tx, by, apps); err != nil {
			return appStoreFailure("", err)
		}
	}
	for _, resource := range released {
		if _, err := tx.Exec(ctx, `SELECT fleet_config_release_assignment($1,$2::uuid)`, resourceClass(resource.Kind), resource.ID); err != nil {
			return deleteFailure(err)
		}
	}
	return nil
}

func packageFailure(key string, err error) error {
	refuse := func(cause string) error { return softwareRefusal(gitPackageAssignment, key, cause) }
	switch {
	case errors.Is(err, pkgcatalogue.ErrForbidden):
		return ErrForbidden
	case errors.Is(err, pkgcatalogue.ErrNotFound), errors.Is(err, pkgcatalogue.ErrConflict):
		return failure("stale-plan")
	case errors.Is(err, pkgcatalogue.ErrDeliveryRoute):
		return refuse("this package is not installed by group assignment here")
	case errors.Is(err, pkgcatalogue.ErrAssignmentLimit):
		return refuse("this package already has as many assignments as one package may have")
	case errors.Is(err, pkgcatalogue.ErrPrerequisiteCycle):
		return refuse("the package it needs first already needs this one")
	case errors.Is(err, pkgcatalogue.ErrVendorSelfUpdate), errors.Is(err, pkgcatalogue.ErrUpdateOwner):
		return refuse("this app is updated another way, so it cannot have an update-only mode, a delay or a deadline")
	case errors.Is(err, pkgcatalogue.ErrInvalid):
		return refuse("this package cannot be assigned with these settings")
	default:
		return transactionFailure(err)
	}
}

func appStoreFailure(key string, err error) error {
	refuse := func(cause string) error {
		if key == "" {
			return GitReferenceRefusal{cause: "App Store assignments: " + cause}
		}
		return softwareRefusal(gitAppStoreAssignment, key, cause)
	}
	switch {
	case errors.Is(err, appsbooks.ErrAssignmentForbidden):
		return ErrForbidden
	case errors.Is(err, appsbooks.ErrAssignmentNotFound):
		return failure("stale-plan")
	case errors.Is(err, mdm.ErrTargetMutationSetChanged):
		return failure("apply-conflict")
	case errors.Is(err, appsbooks.ErrAssignmentCapReached):
		return refuse("this app or this installation has as many assignments as it may have")
	case errors.Is(err, appsbooks.ErrInvalid):
		return refuse("this app cannot be assigned with these settings")
	default:
		return transactionFailure(err)
	}
}
