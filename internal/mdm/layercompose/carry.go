// Package layercompose holds the pure claim-carrying and withholding rules for layered MDM profiles.
package layercompose

import (
	"errors"
	"sort"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

var ErrCarriedPriorityUnset = errors.New("carried group has no current MDM layer priority")

// CarriedClaim is one group claim from the accepted evaluation's claim_inputs,
// including suppressed claimants. Current fields come from the present
// assignment and priority rows, never from a speculative membership match.
type CarriedClaim struct {
	Key                     string
	Candidate               layering.Candidate
	CurrentRevision         int64
	CurrentState            string
	CurrentPriority         *int
	CurrentPriorityRevision *int64
}

// CarryForward retains only accepted group claims whose authored revision is
// still current. It cannot add a claim while correlation is unavailable.
func CarryForward(accepted []CarriedClaim) ([]layering.Entry, error) {
	byKey := map[string][]layering.Candidate{}
	for _, item := range accepted {
		candidate := item.Candidate
		if candidate.Selector != "group" || item.CurrentState != "claim" || item.CurrentRevision != candidate.Revision {
			continue
		}
		if item.Key == "" || candidate.ID == "" || candidate.SelectorRevision == nil || *candidate.SelectorRevision <= 0 {
			return nil, errors.New("accepted group claim is incomplete")
		}
		if item.CurrentPriority == nil || item.CurrentPriorityRevision == nil {
			return nil, ErrCarriedPriorityUnset
		}
		priority := *item.CurrentPriority
		revision := *item.CurrentPriorityRevision
		candidate.Priority = &priority
		candidate.PriorityRevision = &revision
		candidate.Value = append(candidate.Value[:0:0], candidate.Value...)
		byKey[item.Key] = append(byKey[item.Key], candidate)
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([]layering.Entry, 0, len(keys))
	for _, key := range keys {
		candidates := byKey[key]
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].ID < candidates[j].ID })
		for i := 1; i < len(candidates); i++ {
			if candidates[i].ID == candidates[i-1].ID {
				return nil, errors.New("duplicate accepted group claimant")
			}
		}
		entries = append(entries, layering.Entry{Key: key, Candidates: candidates})
	}
	return entries, nil
}
