package fleetconfig

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// GitReferenceRefusal reports a safe reason Git cannot be compared or planned.
// No partial result is returned on a broken reference.
type GitReferenceRefusal struct {
	cause     string
	adoptable []AdoptableGroup
}

// AdoptableGroup is an existing group or profile assignment no apply has bound,
// whose name or place a key in Git also wants. Only an explicit request binds
// the two.
type AdoptableGroup struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// Adoptable is empty unless adopting these resources would clear the refusal.
func (r GitReferenceRefusal) Adoptable() []AdoptableGroup { return r.adoptable }

func (r GitReferenceRefusal) Error() string { return r.cause }

func gitAssignmentRefusal(key, cause string) error {
	return GitReferenceRefusal{cause: "Profile assignment " + key + ": " + cause}
}

// statics are the static groups declared beside the assignments.
func observeGitAssignments(ctx context.Context, q Queryer, specs map[string]gitAssignmentSpec, statics map[string]serialStaticSpec, actions map[string]string) error {
	if len(specs) == 0 {
		return nil
	}
	resolved, err := resolveGitAssignmentProfiles(ctx, q, specs)
	if err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(specs)) {
		// An apply would first create the group, or give it its priority.
		if desired, declared := statics[specs[key].GroupKey]; declared && desired.LayerPriority != nil {
			ready, err := gitGroupHasPriority(ctx, q, specs[key].GroupKey)
			if err != nil {
				return err
			}
			if !ready {
				actions[key] = "create"
				continue
			}
		}
		action, err := observeGitAssignment(ctx, q, key, specs[key], resolved[key])
		if err != nil {
			return err
		}
		actions[key] = action
	}
	return nil
}

// resolveGitAssignmentProfiles finds the exact local library row each pin names.
func resolveGitAssignmentProfiles(ctx context.Context, q Queryer, specs map[string]gitAssignmentSpec) (map[string]uuid.UUID, error) {
	keys := slices.Sorted(maps.Keys(specs))
	refs := make(map[string]gitProfileReference, len(keys))
	var identifiers []string
	var revisions []int32
	seen := map[gitLibraryProfileKey]bool{}
	for _, key := range keys {
		ref := specs[key].ref()
		refs[key] = ref
		if !seen[ref.gitLibraryProfileKey] {
			seen[ref.gitLibraryProfileKey] = true
			identifiers, revisions = append(identifiers, ref.payloadIdentifier), append(revisions, ref.revision)
		}
	}
	library, err := readGitLibraryRevisions(ctx, q, identifiers, revisions)
	if err != nil {
		return nil, err
	}
	resolved, err := resolveGitProfileReferences(refs, library)
	if err != nil {
		return nil, GitReferenceRefusal{cause: err.Error()}
	}
	return resolved, nil
}

func readGitLibraryRevisions(ctx context.Context, q Queryer, identifiers []string, revisions []int32) ([]gitLibraryProfileRevision, error) {
	// Both input keys and the library identifier/revision pairs are unique.
	// Read only the exact numbered rows, never profile bytes or device state.
	// An archived profile can no longer be assigned.
	rows, err := q.Query(ctx, `SELECT r.profile_identifier, r.revision, r.profile_id, p.raw_sha256
FROM unnest($1::text[], $2::integer[]) requested(identifier, revision)
JOIN mdm_profile_library_revisions r ON (r.profile_identifier, r.revision) = (requested.identifier, requested.revision)
JOIN mdm_profiles p ON p.id = r.profile_id AND p.archived_at IS NULL`, identifiers, revisions)
	if err != nil {
		return nil, failure("unavailable")
	}
	defer rows.Close()
	var library []gitLibraryProfileRevision
	for rows.Next() {
		var row gitLibraryProfileRevision
		if rows.Scan(&row.payloadIdentifier, &row.revision, &row.profileID, &row.rawSHA256) != nil {
			return nil, failure("unavailable")
		}
		library = append(library, row)
	}
	if rows.Err() != nil {
		return nil, failure("unavailable")
	}
	return library, nil
}

// readGitAssignmentGroup resolves a portable group key to the static group an
// earlier apply bound to it.
func readGitAssignmentGroup(ctx context.Context, q Queryer, key, groupKey string) (uuid.UUID, error) {
	var groupID uuid.UUID
	var dynamic, hasPriority bool
	err := q.QueryRow(ctx, `SELECT g.id, rule.group_id IS NOT NULL, priority.group_id IS NOT NULL
FROM fleet_config_resource_keys k JOIN device_groups g ON k.resource_id=g.id
LEFT JOIN device_group_rules rule ON rule.group_id=g.id
LEFT JOIN mdm_layer_group_priorities priority ON priority.group_id=g.id
WHERE k.resource_key=$1 AND k.resource_class='group'`, groupKey).Scan(&groupID, &dynamic, &hasPriority)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, gitAssignmentRefusal(key, "static group key is not bound on this instance")
	}
	if err != nil {
		return uuid.Nil, failure("unavailable")
	}
	if dynamic || !hasPriority {
		return uuid.Nil, gitAssignmentRefusal(key, "the group must be static and have a layer priority")
	}
	return groupID, nil
}

// gitGroupHasPriority reports that a group key is bound to a group here that
// can take an assignment.
func gitGroupHasPriority(ctx context.Context, q Queryer, groupKey string) (bool, error) {
	var ready bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM fleet_config_resource_keys k
JOIN mdm_layer_group_priorities p ON p.group_id=k.resource_id
WHERE k.resource_key=$1 AND k.resource_class='group')`, groupKey).Scan(&ready); err != nil {
		return false, failure("unavailable")
	}
	return ready, nil
}

// declaredAssignmentGroup accepts a static group from the same bundle, which this
// plan may still have to create, adopt or give a layer priority.
func declaredAssignmentGroup(ctx context.Context, q Queryer, key string, group uuid.UUID, desired serialStaticSpec) (uuid.UUID, error) {
	if desired.LayerPriority != nil {
		return group, nil
	}
	if group != uuid.Nil {
		priority, err := groups.ReadLayerPriority(ctx, q, group)
		if err != nil {
			return uuid.Nil, failure("unavailable")
		}
		if priority != nil {
			return group, nil
		}
	}
	return uuid.Nil, gitAssignmentRefusal(key, "the group needs a layer priority. Set layerPriority on it in Git, or a priority here")
}

func observeGitAssignment(ctx context.Context, q Queryer, key string, spec gitAssignmentSpec, profileID uuid.UUID) (string, error) {
	groupID, err := readGitAssignmentGroup(ctx, q, key, spec.GroupKey)
	if err != nil {
		return "", err
	}
	// This is the natural authoring slot enforced by the native group writer,
	// not a display-name match or a read of per-device delivery rows. Two
	// matches are enough to refuse an ambiguous existing slot.
	rows, err := q.Query(ctx, `SELECT r.profile_id
FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON (r.assignment_id,r.revision)=(a.id,a.current_revision)
JOIN mdm_profiles p ON p.id=r.profile_id
WHERE a.selector_kind='group' AND a.authoring_kind='profile' AND a.group_id=$1
AND r.state='claim' AND p.profile_identifier=$2 LIMIT 2`, groupID, spec.PayloadIdentifier)
	if err != nil {
		return "", failure("unavailable")
	}
	defer rows.Close()
	action := "create"
	if rows.Next() {
		var current uuid.UUID
		if rows.Scan(&current) != nil {
			return "", failure("unavailable")
		}
		if rows.Next() {
			return "", gitAssignmentRefusal(key, "more than one current group profile claim matches")
		}
		action = "update"
		if current == profileID {
			action = "noop"
		}
	}
	if rows.Err() != nil {
		return "", failure("unavailable")
	}
	return action, nil
}
