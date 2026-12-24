package layercompose

import (
	"bytes"
	"reflect"
	"sort"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

// WithheldChange records a candidate difference that cannot be delivered while
// an unrelated canonical key blocks the complete generation.
type WithheldChange struct {
	Key             string           `json:"key"`
	Kind            string           `json:"kind"`
	AcceptedSource  *layering.Source `json:"acceptedSource,omitempty"`
	CandidateSource *layering.Source `json:"candidateSource,omitempty"`
	WithheldSince   time.Time        `json:"withheldSince"`
}

// WithheldConflictChanges compares a conflict's unambiguous candidate choices
// with the accepted generation. The conflicting keys themselves have no known
// winner and are excluded. A selected result clears the withheld state.
func WithheldConflictChanges(accepted []layering.Selected, candidate layering.Result, previous []WithheldChange, now time.Time) []WithheldChange {
	if candidate.Status != "conflict" {
		return nil
	}
	conflicting := make(map[string]bool, len(candidate.Conflicts))
	for _, conflict := range candidate.Conflicts {
		conflicting[conflict.Key] = true
	}
	before := make(map[string]layering.Selected, len(accepted))
	for _, entry := range accepted {
		before[entry.Key] = entry
	}
	after := make(map[string]layering.Selected, len(candidate.CandidateEntries))
	for _, entry := range candidate.CandidateEntries {
		after[entry.Key] = entry
	}
	since := make(map[string]time.Time, len(previous))
	for _, change := range previous {
		since[change.Key+"\x00"+change.Kind] = change.WithheldSince
	}
	keys := make(map[string]bool, len(before)+len(after))
	for key := range before {
		keys[key] = true
	}
	for key := range after {
		keys[key] = true
	}
	changes := make([]WithheldChange, 0)
	for key := range keys {
		if conflicting[key] {
			continue
		}
		old, hadOld := before[key]
		newEntry, hasNew := after[key]
		oldPresent := hadOld && old.Desired == "present"
		newPresent := hasNew && newEntry.Desired == "present"
		kind := ""
		switch {
		case oldPresent && !newPresent:
			kind = "revocation"
		case !oldPresent && newPresent:
			kind = "grant"
		case oldPresent && newPresent && (!bytes.Equal(old.Value, newEntry.Value) || !reflect.DeepEqual(old.Source, newEntry.Source)):
			kind = "change"
		}
		if kind == "" {
			continue
		}
		change := WithheldChange{Key: key, Kind: kind, WithheldSince: now}
		if hadOld {
			source := old.Source
			change.AcceptedSource = &source
		}
		if hasNew {
			source := newEntry.Source
			change.CandidateSource = &source
		}
		if first, exists := since[key+"\x00"+kind]; exists {
			change.WithheldSince = first
		}
		changes = append(changes, change)
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Key < changes[j].Key })
	return changes
}
