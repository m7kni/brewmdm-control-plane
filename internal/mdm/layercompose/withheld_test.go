package layercompose

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

func TestWithheldRevocationCompositeClears(t *testing.T) {
	t.Parallel()
	priority := 20
	group := func(id string) layering.Candidate {
		return layering.Candidate{ID: id, Revision: 1, Selector: "group", SelectorID: id, SelectorRevision: int64Pointer(1), Priority: &priority, Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`)}
	}
	accepted := []layering.Selected{{Key: "pppc/grant", Desired: "present", Value: json.RawMessage(`true`), Source: layering.Source{AssignmentID: "g1", Revision: 1}}}
	blocked := layering.Evaluate([]layering.Entry{{Key: "opaque/profile/k2", Candidates: []layering.Candidate{group("g2"), group("g3")}}}, layering.Target{ProfileRoute: "imperative", RetainedGeneration: 1})
	if blocked.Status != "conflict" || len(blocked.Entries) != 0 {
		t.Fatalf("candidate should be withheld: %+v", blocked)
	}
	now := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	changes := WithheldConflictChanges(accepted, blocked, nil, now)
	if len(changes) != 1 || changes[0].Key != "pppc/grant" || changes[0].Kind != "revocation" || !changes[0].WithheldSince.Equal(now) {
		t.Fatalf("withheld changes = %+v", changes)
	}
	later := WithheldConflictChanges(accepted, blocked, changes, now.Add(time.Minute))
	if len(later) != 1 || !later[0].WithheldSince.Equal(now) {
		t.Fatalf("withheld age reset: %+v", later)
	}
	resolved := layering.Evaluate([]layering.Entry{{Key: "opaque/profile/k2", Candidates: []layering.Candidate{group("g3")}}}, layering.Target{ProfileRoute: "imperative", RetainedGeneration: 1})
	if resolved.Status != "selected" || len(WithheldConflictChanges(accepted, resolved, later, now.Add(2*time.Minute))) != 0 {
		t.Fatalf("resolved tie still withheld: %+v", resolved)
	}
}
