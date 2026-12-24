package versionlock

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	protocolversionlock "github.com/m7kni/brewmdm-protocol/go/versionlock"
)

const coreFormulaPrefix = "homebrew/core/"

var (
	formulaIdentityPattern = regexp.MustCompile(protocolversionlock.PackageIdentityPatternV1)
	// Compare numeric-led release labels only. A trailing _N is a
	// positive revision; without it the revision is zero. Refuse ambiguous
	// spellings (including extra underscores), rather than normalising them.
	installedFormulaPattern = regexp.MustCompile(`^([0-9][A-Za-z0-9]*(?:[.+-][A-Za-z0-9]+)*)(?:_([1-9][0-9]*))?$`)
)

type inventoryDriftPackage struct {
	Token     string
	Tap       string
	Installed json.RawMessage
	Matches   bool
}

func projectInventoryDrift(manifest Manifest, raw []byte) (InventoryObservation, error) {
	var packages []inventoryDriftPackage
	if raw != nil {
		if err := json.Unmarshal(raw, &packages); err != nil {
			return InventoryObservation{}, err
		}
	}
	observation := InventoryObservation{Attributable: true, Complete: true, Unproven: map[string]bool{}}
	candidates := make(map[string]bool, len(manifest.Formulae)+len(packages))
	for _, formula := range manifest.Formulae {
		candidates[formula.Identity] = true
		version, _, ok := splitInstalledFormula(formula.Version)
		if !strings.HasPrefix(formula.Identity, coreFormulaPrefix) || !formulaIdentityPattern.MatchString(formula.Identity) ||
			!ok || version != formula.Version || formula.Revision > protocolversionlock.MaximumSafeIntegerV1 {
			observation.Unproven[formula.Identity] = true
		}
	}
	for _, pkg := range packages {
		if pkg.Tap == "" {
			continue
		}
		identity := coreFormulaPrefix + pkg.Token
		// An unchanged report advances the head but its current package rows
		// still reference the history observation representing those facts.
		if !pkg.Matches || !formulaIdentityPattern.MatchString(identity) {
			observation.Complete = false
			continue
		}
		candidates[identity] = true
		versions, ok := readInstalledFormulae(identity, pkg.Installed)
		if !ok {
			observation.Unproven[identity] = true
			continue
		}
		observation.Packages = append(observation.Packages, versions...)
	}
	for _, pkg := range packages {
		identity := coreFormulaPrefix + pkg.Token
		if pkg.Tap == "" && candidates[identity] {
			// An unqualified token cannot identify a core install, but its
			// presence makes that candidate's core comparison ambiguous.
			observation.Unproven[identity] = true
		}
	}
	return observation, nil
}

func readInstalledFormulae(identity string, raw []byte) ([]InstalledFormula, bool) {
	var entries []struct{ Version string }
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) == 0 {
		return nil, false
	}
	seen := make(map[string]bool, len(entries))
	installed := make([]InstalledFormula, 0, len(entries))
	for _, entry := range entries {
		version, revision, ok := splitInstalledFormula(entry.Version)
		if !ok || seen[entry.Version] {
			return nil, false
		}
		seen[entry.Version] = true
		installed = append(installed, InstalledFormula{Identity: identity, Version: version, Revision: revision})
	}
	return installed, true
}

func splitInstalledFormula(value string) (string, uint64, bool) {
	if uint64(len(value)) > protocolversionlock.TextUTF8BytesV1 {
		return "", 0, false
	}
	parts := installedFormulaPattern.FindStringSubmatch(value)
	if parts == nil {
		return "", 0, false
	}
	if parts[2] == "" {
		return parts[1], 0, true
	}
	revision, err := strconv.ParseUint(parts[2], 10, 64)
	return parts[1], revision, err == nil && revision <= protocolversionlock.MaximumSafeIntegerV1
}
