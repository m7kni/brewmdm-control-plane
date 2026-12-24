package versionlock

import "sort"

type DriftStatus string

const (
	DriftExact      DriftStatus = "exact"
	DriftMissing    DriftStatus = "missing"
	DriftDifferent  DriftStatus = "different"
	DriftUnexpected DriftStatus = "unexpected"
	DriftUnproven   DriftStatus = "unproven"
)

// InventoryObservation represents observed state, not application of an
// assignment. Attributable means it belongs to the endpoint being compared.
// Unproven identifies formulae whose identity or installed versions cannot be
// compared even if the rest of the observation can be used.
type InventoryObservation struct {
	Attributable bool
	Complete     bool
	Packages     []InstalledFormula
	Unproven     map[string]bool
}
type InstalledFormula struct {
	Identity, Version string
	Revision          uint64
}
type Drift struct {
	Identity string      `json:"identity"`
	Status   DriftStatus `json:"status"`
}

func ComputeDrift(manifest Manifest, observation InventoryObservation) ([]Drift, error) {
	if _, _, err := CanonicalManifest(manifest); err != nil {
		return nil, err
	}
	want := map[string]Formula{}
	for _, formula := range manifest.Formulae {
		want[formula.Identity] = formula
	}
	got := map[string][]InstalledFormula{}
	for _, item := range observation.Packages {
		if !identity(item.Identity) || item.Version == "" {
			return nil, ErrInvalidContract
		}
		got[item.Identity] = append(got[item.Identity], item)
	}
	result := make([]Drift, 0, len(want)+len(got))
	for identity, formula := range want {
		status := DriftUnproven
		if observation.Attributable && observation.Complete && !observation.Unproven[identity] {
			installed := got[identity]
			switch {
			case len(installed) == 0:
				status = DriftMissing
			case len(installed) == 1 && installed[0].Version == formula.Version && installed[0].Revision == formula.Revision:
				status = DriftExact
			default:
				status = DriftDifferent
			}
		}
		result = append(result, Drift{Identity: identity, Status: status})
	}
	if observation.Attributable && observation.Complete {
		for identity := range got {
			if _, assigned := want[identity]; !assigned && !observation.Unproven[identity] {
				result = append(result, Drift{Identity: identity, Status: DriftUnexpected})
			}
		}
		for identity := range observation.Unproven {
			if _, assigned := want[identity]; !assigned {
				result = append(result, Drift{Identity: identity, Status: DriftUnproven})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Identity < result[j].Identity })
	return result, nil
}
