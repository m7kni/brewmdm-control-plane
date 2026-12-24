package layercompose

import (
	"sort"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

// diagnosticEntries excludes malformed or priority-unset claims from the
// candidate projection. Exclusion is NOT a revocation: their possible keys
// remain uncertain and are filtered from withheld/causal comparisons.
func diagnosticEntries(claims []layerClaim) ([]layering.Entry, map[string]bool, bool) {
	byKey := map[string][]layering.Candidate{}
	uncertain := map[string]bool{}
	uncertainPPPC := false
	for _, claim := range claims {
		entries, _, status := mapClaims([]layerClaim{claim})
		if status != "selected" {
			for _, key := range claim.absent {
				uncertain[key] = true
			}
			if claim.identifier != "" {
				uncertain["opaque/profile/"+claim.identifier] = true
			}
			for _, typ := range claim.payloadTypes {
				if typ == "com.apple.TCC.configuration-profile-policy" {
					uncertainPPPC = true
				}
			}
			continue
		}
		for _, entry := range entries {
			byKey[entry.Key] = append(byKey[entry.Key], entry.Candidates...)
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([]layering.Entry, 0, len(keys))
	for _, key := range keys {
		if certainDiagnosticKey(key, uncertain, uncertainPPPC) {
			entries = append(entries, layering.Entry{Key: key, Candidates: byKey[key]})
		}
	}
	return entries, uncertain, uncertainPPPC
}

func certainDiagnosticKey(key string, uncertain map[string]bool, pppc bool) bool {
	if uncertain[key] {
		return false
	}
	if pppc && strings.HasPrefix(key, "pppc/") {
		return false
	}
	return true
}

func filterUncertainChanges(changes []WithheldChange, uncertain map[string]bool, pppc bool) []WithheldChange {
	result := changes[:0]
	for _, item := range changes {
		if certainDiagnosticKey(item.Key, uncertain, pppc) {
			result = append(result, item)
		}
	}
	return result
}
func filterUncertainCauses(causes []map[string]any, uncertain map[string]bool, pppc bool) []map[string]any {
	result := causes[:0]
	for _, item := range causes {
		key, _ := item["key"].(string)
		if certainDiagnosticKey(key, uncertain, pppc) {
			result = append(result, item)
		}
	}
	return result
}
