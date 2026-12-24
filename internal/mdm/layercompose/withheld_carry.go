package layercompose

import (
	"sort"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

// withheldCarriedChanges makes the unobservable membership revocation risk
// durable even when the selected profile bytes did not change. An explicit
// assignment retraction still revokes through the normal composition path.
func withheldCarriedChanges(entries []layering.Selected, previous []WithheldChange, now time.Time, carriedAssignments map[string]bool) []WithheldChange {
	since := map[string]time.Time{}
	for _, item := range previous {
		if item.Kind == "membership-unverified" {
			since[item.Key] = item.WithheldSince
		}
	}
	var changes []WithheldChange
	seen := map[string]bool{}
	for _, entry := range entries {
		if seen[entry.Key] {
			continue
		}
		carried := carriedAssignments[entry.Source.AssignmentID]
		for _, source := range entry.SuppressedSources {
			carried = carried || carriedAssignments[source.AssignmentID]
		}
		if !carried {
			continue
		}
		seen[entry.Key] = true
		date := now
		if first, ok := since[entry.Key]; ok {
			date = first
		}
		source := entry.Source
		changes = append(changes, WithheldChange{Key: entry.Key, Kind: "membership-unverified", AcceptedSource: &source, CandidateSource: &source, WithheldSince: date})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Key < changes[j].Key })
	return changes
}
