package fleetconfig

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const profileAssignmentClass = "profile_assignment"

// assignmentTarget is what a portable assignment names on this installation.
// groupID is nil while the same plan has yet to create the group.
type assignmentTarget struct {
	groupID, profileID uuid.UUID
}

// assignmentClaim is a current claim of one profile identifier by one group.
type assignmentClaim struct {
	id      uuid.UUID
	name    string
	key     string
	library bool
}

// loadAssignments adds the assignments bound to keys and resolves the ones this
// bundle declares. A complete scope covers only declared assignments: the
// console's own assignments are in the MDMProfile backup records.
func (loader PostgresLoader) loadAssignments(ctx context.Context, q Queryer, snapshot *Snapshot, keys persistedKeys, adopting map[string]bool, limits Limits) error {
	specs := map[string]gitAssignmentSpec{}
	for _, d := range loader.Documents {
		if d.Resource.Kind != gitProfileAssignment || d.Resource.DesiredState != "present" {
			continue
		}
		var spec gitAssignmentSpec
		if err := decodeSpec(d.Resource, &spec); err != nil {
			return err
		}
		specs[d.Resource.Key] = spec
	}
	declaredKeys := map[string]bool{}
	for key := range specs {
		declaredKeys[key] = true
	}
	bound, err := keys.bound(profileAssignmentClass, gitProfileAssignment, snapshot.Scope, declaredKeys)
	if err != nil {
		return err
	}
	live, err := readBoundAssignments(ctx, q, slices.Collect(maps.Values(bound)))
	if err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(bound)) {
		row, found := live[bound[key]]
		desired, declared := specs[key]
		if !declared && (!found || row.withdrawn) {
			continue
		}
		// keys also holds a group that this same plan adopts.
		groupKey := keys["group\x00"+row.groupID.String()]
		if !found || groupKey == "" || row.identifier == nil || row.revision == nil || row.digest == nil ||
			declared && (desired.GroupKey != groupKey || desired.PayloadIdentifier != *row.identifier) {
			return gitAssignmentRefusal(key, "this key belongs to an assignment of another group or profile here. Use a new key")
		}
		resource, err := canonicalLive(gitProfileAssignment, key, uint64(row.current), key, // #nosec G115 -- the schema requires a positive revision.
			gitAssignmentSpec{GroupKey: groupKey, PayloadIdentifier: *row.identifier, Revision: *row.revision, ContentDigest: *row.digest}, limits)
		if err != nil {
			return err
		}
		resource.ID, resource.adopting, resource.withdrawn = bound[key].String(), adopting[bound[key].String()], row.withdrawn
		snapshot.Resources = append(snapshot.Resources, resource)
		if loader.Documents == nil {
			// Export plans its own output, so its live assignments are desired too.
			var spec gitAssignmentSpec
			document, err := resourceFromBytes(resource.Canonical)
			if err != nil || decodeSpec(document, &spec) != nil {
				return failure("unavailable")
			}
			specs[key] = spec
		}
	}
	return loader.resolveAssignmentTargets(ctx, q, snapshot, keys, specs, bound)
}

// bound returns the keys of one class in scope. A complete scope covers only the
// declared ones, because other records already list the rest.
func (keys persistedKeys) bound(class, kind string, scope Scope, declared map[string]bool) (map[string]uuid.UUID, error) {
	bound := map[string]uuid.UUID{}
	for identity, key := range keys {
		id, ok := strings.CutPrefix(identity, class+"\x00")
		if !ok || !declared[key] && (scope.Mode == "complete" || !selected(scope, kind, key)) {
			continue
		}
		parsed, err := canonicalid.Read(id)
		if err != nil {
			return nil, failure("unavailable")
		}
		bound[key] = parsed
	}
	if uint64(len(bound)) > fleetBounds.SnapshotRowsPerKind {
		return nil, failure("unavailable")
	}
	return bound, nil
}

type boundAssignment struct {
	current            int64
	withdrawn          bool
	groupID            uuid.UUID
	identifier, digest *string
	revision           *int32
}

// readBoundAssignments reads each assignment's current claim, or the last one
// if the assignment has since been removed from the group.
func readBoundAssignments(ctx context.Context, q Queryer, ids []uuid.UUID) (map[uuid.UUID]boundAssignment, error) {
	live := map[uuid.UUID]boundAssignment{}
	if len(ids) == 0 {
		return live, nil
	}
	rows, err := q.Query(ctx, `SELECT a.id,a.current_revision,head.state<>'claim',a.group_id,l.profile_identifier,l.revision,encode(p.raw_sha256,'hex')
FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions head ON (head.assignment_id,head.revision)=(a.id,a.current_revision)
LEFT JOIN LATERAL (SELECT r.profile_id FROM mdm_layer_assignment_revisions r WHERE r.assignment_id=a.id AND r.state='claim' ORDER BY r.revision DESC LIMIT 1) claim ON true
LEFT JOIN mdm_profile_library_revisions l ON l.profile_id=claim.profile_id
LEFT JOIN mdm_profiles p ON p.id=l.profile_id
WHERE a.id=ANY($1::uuid[]) AND a.selector_kind='group' AND a.authoring_kind='profile'`, ids)
	if err != nil {
		return nil, failure("unavailable")
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var row boundAssignment
		if rows.Scan(&id, &row.current, &row.withdrawn, &row.groupID, &row.identifier, &row.revision, &row.digest) != nil {
			return nil, failure("unavailable")
		}
		live[id] = row
	}
	if rows.Err() != nil {
		return nil, failure("unavailable")
	}
	return live, nil
}

// resolveAssignmentTargets binds the exact local group and library revision to
// the snapshot, and refuses a group that already has the profile another way.
func (loader PostgresLoader) resolveAssignmentTargets(ctx context.Context, q Queryer, snapshot *Snapshot, keys persistedKeys, specs map[string]gitAssignmentSpec, bound map[string]uuid.UUID) error {
	snapshot.assignments = map[string]assignmentTarget{}
	if len(specs) == 0 {
		return nil
	}
	resolved, err := resolveGitAssignmentProfiles(ctx, q, specs)
	if err != nil {
		return err
	}
	adoptable := []AdoptableGroup{}
	declared := loader.serialSpecs()
	for _, key := range slices.Sorted(maps.Keys(specs)) {
		spec := specs[key]
		var groupID uuid.UUID
		if group, ok := declared[spec.GroupKey]; ok {
			groupID, err = declaredAssignmentGroup(ctx, q, key, keys.groupID(spec.GroupKey), group)
		} else {
			groupID, err = readGitAssignmentGroup(ctx, q, key, spec.GroupKey)
		}
		if err != nil {
			return err
		}
		claims, err := readAssignmentClaims(ctx, q, groupID, spec.PayloadIdentifier)
		if err != nil {
			return err
		}
		id, isBound := bound[key]
		switch {
		case len(claims) > 1:
			return gitAssignmentRefusal(key, "more than one current group profile claim matches")
		case len(claims) == 0 || claims[0].id == id:
		case claims[0].key != "":
			return gitAssignmentRefusal(key, "this group already has this profile under the key "+claims[0].key)
		case isBound || !claims[0].library:
			return gitAssignmentRefusal(key, "this group already has this profile from another assignment. Remove that assignment first")
		default:
			adoptable = append(adoptable, AdoptableGroup{Key: key, Name: claims[0].name})
			continue
		}
		observation := assignmentObservation{GroupID: groupID.String(), ProfileID: resolved[key].String()}
		if groupID == uuid.Nil {
			observation.GroupID, observation.GroupKey = "", spec.GroupKey
		}
		observed, err := CanonicalJSON(observation)
		if err != nil {
			return err
		}
		revision := uint64(spec.Revision) // #nosec G115 -- canonical assignments have a positive revision.
		snapshot.Dependencies = append(snapshot.Dependencies, Observation{Class: "dependency", Kind: assignmentDependency, Key: key, Exists: true, ObservedRevision: &revision, CanonicalObservation: observed})
		snapshot.assignments[key] = assignmentTarget{groupID: groupID, profileID: resolved[key]}
	}
	if len(adoptable) > 0 {
		return GitReferenceRefusal{cause: "Profile assignment " + adoptable[0].Key + ": this group already has this profile. Adopt that assignment, or remove it first.", adoptable: adoptable}
	}
	return nil
}

const assignmentDependency = "ProfileAssignmentTarget"

// assignmentObservation names the group by key only while the same plan has yet
// to create it.
type assignmentObservation struct {
	GroupID   string `json:"groupId,omitempty"`
	GroupKey  string `json:"groupKey,omitempty"`
	ProfileID string `json:"profileId"`
}

func validAssignmentObservation(raw []byte) bool {
	var v assignmentObservation
	if decodeClosed(raw, []string{"profileId"}, &v, "groupId", "groupKey") != nil || canonicalid.Valid(v.GroupID) == validKey(v.GroupKey) ||
		v.GroupID != "" && v.GroupKey != "" || !canonicalid.Valid(v.ProfileID) {
		return false
	}
	canonical, err := CanonicalJSON(v)
	return err == nil && string(canonical) == string(raw)
}

// readAssignmentClaims finds the current claims in the slot the console's own
// writer keeps unique. Two are enough to show that it is ambiguous.
func readAssignmentClaims(ctx context.Context, q Queryer, groupID uuid.UUID, identifier string) ([]assignmentClaim, error) {
	rows, err := q.Query(ctx, `SELECT a.id,a.display_name,coalesce(k.resource_key,''),l.profile_id IS NOT NULL
FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions r ON (r.assignment_id,r.revision)=(a.id,a.current_revision)
JOIN mdm_profiles p ON p.id=r.profile_id
LEFT JOIN mdm_profile_library_revisions l ON l.profile_id=r.profile_id
LEFT JOIN fleet_config_resource_keys k ON k.resource_class='profile_assignment' AND k.resource_id=a.id
WHERE a.selector_kind='group' AND a.authoring_kind='profile' AND a.group_id=$1 AND r.state='claim' AND p.profile_identifier=$2 LIMIT 2`, groupID, identifier)
	if err != nil {
		return nil, failure("unavailable")
	}
	defer rows.Close()
	claims := []assignmentClaim{}
	for rows.Next() {
		var claim assignmentClaim
		if rows.Scan(&claim.id, &claim.name, &claim.key, &claim.library) != nil {
			return nil, failure("unavailable")
		}
		claims = append(claims, claim)
	}
	if rows.Err() != nil {
		return nil, failure("unavailable")
	}
	return claims, nil
}

// adoptAssignment names the one unbound library claim a chosen key adopts.
// adopted holds the groups the same request adopts, which no apply has bound yet.
func adoptAssignment(ctx context.Context, q Queryer, key string, document Resource, adopted map[string]uuid.UUID) (AdoptRef, error) {
	var spec gitAssignmentSpec
	if err := decodeSpec(document, &spec); err != nil {
		return AdoptRef{}, err
	}
	groupID, ok := adopted[spec.GroupKey]
	if !ok {
		var err error
		if groupID, err = readGitAssignmentGroup(ctx, q, key, spec.GroupKey); err != nil {
			return AdoptRef{}, err
		}
	}
	claims, err := readAssignmentClaims(ctx, q, groupID, spec.PayloadIdentifier)
	if err != nil {
		return AdoptRef{}, err
	}
	if len(claims) != 1 || claims[0].key != "" || !claims[0].library {
		return AdoptRef{}, gitAssignmentRefusal(key, "no assignment of this profile is free to adopt. Prepare the plan again")
	}
	return AdoptRef{Key: key, From: importedKey(gitProfileAssignment, claims[0].id.String())}, nil
}

// entryName is the readable part of a derived path. An assignment has no name,
// and an ADE definition uses its key because Apple allows any name.
func entryName(r Resource) (string, error) {
	if r.Kind == gitProfileAssignment || r.Kind == gitADEDefinition || r.Kind == gitSetting || r.Kind == gitPlatformDefault || softwareKind(r.Kind) {
		return r.Key, nil
	}
	var spec struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(r.Spec, &spec) != nil {
		return "", failure("unavailable")
	}
	return spec.Name, nil
}
