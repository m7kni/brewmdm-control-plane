package fleetconfig

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const dynamicGroup = "DynamicGroup"

// A note says what a reader cannot see in an entry's documents.
const (
	// The plan reviews the rule. Membership follows the next evaluation.
	NoteLaterMembership = "later-membership"
	// NoteLaterAppRemovals: the entry changes the rule of a dynamic group that
	// gives devices an App Store app. The rule is evaluated after the apply, so the
	// plan cannot list the apps which the devices that leave then lose.
	NoteLaterAppRemovals = "later-app-removals"
	// NoteRequirementAddedAgain: the package that this one needs first was retired
	// and added again. Git names both entries alike, and the apply moves the
	// requirement to the live one.
	NoteRequirementAddedAgain = "requirement-added-again"
)

func (s *Snapshot) note(key, note string) {
	if s.notes == nil {
		s.notes = map[string][]string{}
	}
	s.notes[key] = append(s.notes[key], note)
}

// Mark every changed rule. Add the app warning when an App Store assignment
// will remain or begin. An assignment that ends lists removals on its own entry.
func (loader PostgresLoader) loadRuleNotes(ctx context.Context, q Queryer, snapshot *Snapshot) error {
	live := map[string]LiveResource{}
	for _, resource := range snapshot.Resources {
		live[resource.Key] = resource
	}
	changed := map[uuid.UUID]string{}
	assigned, ending := map[string]bool{}, []uuid.UUID{}
	for _, d := range loader.Documents {
		current, exists := live[d.Resource.Key]
		present := d.Resource.DesiredState == "present"
		switch {
		case d.Resource.Kind == dynamicGroup && present && exists:
			changes, err := changesRule(current.Canonical, d.Canonical)
			if err != nil {
				return err
			}
			if !changes {
				continue
			}
			id, err := canonicalid.Read(current.ID)
			if err != nil {
				return failure("unavailable")
			}
			changed[id] = d.Resource.Key
		case d.Resource.Kind == gitAppStoreAssignment && present:
			var spec gitAppStoreSpec
			if err := decodeSpec(d.Resource, &spec); err != nil {
				return err
			}
			assigned[spec.GroupKey] = true
		case d.Resource.Kind == gitAppStoreAssignment && exists:
			id, err := canonicalid.Read(current.ID)
			if err != nil {
				return failure("unavailable")
			}
			ending = append(ending, id)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, 0, len(changed))
	for id := range changed {
		ids = append(ids, id)
	}
	rows, err := q.Query(ctx, `SELECT DISTINCT group_id FROM mdm_apps_books_group_assignments WHERE group_id=ANY($1::uuid[]) AND removed_at IS NULL AND id<>ALL($2::uuid[])`, ids, ending)
	if err != nil {
		return failure("unavailable")
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if rows.Scan(&id) != nil {
			return failure("unavailable")
		}
		assigned[changed[id]] = true
	}
	if rows.Err() != nil {
		return failure("unavailable")
	}
	for _, key := range changed {
		snapshot.note(key, NoteLaterMembership)
		if assigned[key] {
			snapshot.note(key, NoteLaterAppRemovals)
		}
	}
	return nil
}

// changesRule compares the rules of two canonical dynamic groups.
func changesRule(before, after []byte) (bool, error) {
	rule := func(canonical []byte) ([]byte, error) {
		resource, err := resourceFromBytes(canonical)
		if err != nil {
			return nil, invalid()
		}
		var spec dynamicSpec
		if resource.Kind != dynamicGroup || decodeSpec(resource, &spec) != nil {
			return nil, invalid()
		}
		return CanonicalJSON(spec.Rule)
	}
	old, err := rule(before)
	if err != nil {
		return false, err
	}
	desired, err := rule(after)
	return string(old) != string(desired), err
}

// requirementOf is the installer identifier that a canonical package assignment
// needs first, or nothing.
func requirementOf(canonical []byte) string {
	resource, err := resourceFromBytes(canonical)
	if err != nil {
		return ""
	}
	var spec gitPackageSpec
	if resource.Kind != gitPackageAssignment || decodeSpec(resource, &spec) != nil {
		return ""
	}
	return spec.PrerequisiteInstallerIdentifier
}

// ValidatePlanNotes refuses a saved plan with a note that its own digest-bound
// documents rule out, before anyone reads it.
func ValidatePlanNotes(plan Plan) error {
	for _, entry := range plan.Entries {
		for i, note := range entry.Notes {
			if entry.Action != "update" && entry.Action != "adopt" || slices.Contains(entry.Notes[:i], note) {
				return invalid()
			}
			switch note {
			case NoteLaterMembership, NoteLaterAppRemovals:
				if changes, err := changesRule(entry.Before, entry.After); err != nil || !changes {
					return invalid()
				}
			case NoteRequirementAddedAgain:
				if needs := requirementOf(entry.After); needs == "" || needs != requirementOf(entry.Before) {
					return invalid()
				}
			default:
				return invalid()
			}
		}
	}
	return nil
}
