package versionlock

import "sort"

// PromotionChange is a presentation-neutral exact diff. It deliberately does
// not infer upgrade direction from version strings.
type PromotionChange struct {
	Identity string `json:"identity"`
	Kind     string `json:"kind"`
}

func DiffPromotion(from, to Manifest) ([]PromotionChange, error) {
	if _, _, err := CanonicalManifest(from); err != nil {
		return nil, err
	}
	if _, _, err := CanonicalManifest(to); err != nil {
		return nil, err
	}
	before, after := map[string]Formula{}, map[string]Formula{}
	for _, formula := range from.Formulae {
		before[formula.Identity] = formula
	}
	for _, formula := range to.Formulae {
		after[formula.Identity] = formula
	}
	changes := []PromotionChange{}
	for identity, old := range before {
		newer, exists := after[identity]
		if !exists {
			changes = append(changes, PromotionChange{Identity: identity, Kind: "removed"})
			continue
		}
		if old.Version != newer.Version || old.Revision != newer.Revision {
			changes = append(changes, PromotionChange{Identity: identity, Kind: "version-or-revision"})
		}
		if !sameStrings(old.Dependencies, newer.Dependencies) {
			changes = append(changes, PromotionChange{Identity: identity, Kind: "dependencies"})
		}
		if !sameBottles(old.Bottles, newer.Bottles) {
			changes = append(changes, PromotionChange{Identity: identity, Kind: "bottle-coordinates"})
		}
	}
	for identity := range after {
		if _, exists := before[identity]; !exists {
			changes = append(changes, PromotionChange{Identity: identity, Kind: "added"})
		}
	}
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Identity == changes[j].Identity {
			return changes[i].Kind < changes[j].Kind
		}
		return changes[i].Identity < changes[j].Identity
	})
	return changes, nil
}
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func sameBottles(a, b []Bottle) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
