package layercompose

import (
	"encoding/json"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

type overlapClaim struct {
	AssignmentID string `json:"assignmentId"`
	Revision     int64  `json:"revision"`
}

type standingIdentityOverlap struct {
	Key    string         `json:"key"`
	Winner string         `json:"winner,omitempty"`
	Claims []overlapClaim `json:"claims"`
}

// Record identity evidence on the evaluation, not the accepted generation.
// A lower tier can start or stop competing without changing the material sent
// to the device. Keep only competing revisions and key names, never values.
func standingOverlapEvidence(status string, entries []layering.Entry, result layering.Result) ([]byte, error) {
	var winners map[string]string
	switch status {
	case "selected", "unchanged":
		winners = make(map[string]string, len(result.Entries))
		for _, entry := range result.Entries {
			winners[entry.Key] = entry.Source.AssignmentID
		}
	case "conflict":
		winners = make(map[string]string, len(result.Conflicts))
		for _, conflict := range result.Conflicts {
			winners[conflict.Key] = ""
		}
	default:
		return nil, nil
	}
	var overlaps []standingIdentityOverlap
	for _, entry := range entries {
		winner, resolved := winners[entry.Key]
		if !resolved || len(entry.Candidates) < 2 || !slices.ContainsFunc(entry.Candidates, func(c layering.Candidate) bool {
			return c.Selector == "all-devices"
		}) {
			continue
		}
		claims := make([]overlapClaim, 0, len(entry.Candidates))
		for _, candidate := range entry.Candidates {
			claims = append(claims, overlapClaim{AssignmentID: candidate.ID, Revision: candidate.Revision})
		}
		overlaps = append(overlaps, standingIdentityOverlap{Key: entry.Key, Winner: winner, Claims: claims})
	}
	if len(overlaps) == 0 {
		return nil, nil
	}
	return json.Marshal(overlaps)
}
