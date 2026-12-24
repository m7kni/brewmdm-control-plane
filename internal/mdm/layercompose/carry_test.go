package layercompose

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

func TestCarryForwardUsesOnlyAcceptedUnchangedGroupClaims(t *testing.T) {
	t.Parallel()
	priority := 10
	candidate := func(id string) layering.Candidate {
		return layering.Candidate{ID: id, Revision: 3, Selector: "group", SelectorID: "group", SelectorRevision: int64Pointer(7), Authoring: "profile", Desired: "present", Priority: &priority, Value: json.RawMessage(`true`)}
	}
	currentPriority := 20
	priorityRevision := int64(9)
	entries, err := CarryForward([]CarriedClaim{
		{Key: "restrictions/allowCamera", Candidate: candidate("retained"), CurrentRevision: 3, CurrentState: "claim", CurrentPriority: &currentPriority, CurrentPriorityRevision: &priorityRevision},
		{Key: "restrictions/allowBluetooth", Candidate: candidate("retracted"), CurrentRevision: 3, CurrentState: "retracted", CurrentPriority: &currentPriority},
		{Key: "restrictions/allowUSB", Candidate: candidate("revised"), CurrentRevision: 4, CurrentState: "claim", CurrentPriority: &currentPriority},
		{Key: "restrictions/allowAirDrop", Candidate: layering.Candidate{ID: "device", Revision: 3, Selector: "device", SelectorID: "device", Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`)}, CurrentRevision: 3, CurrentState: "claim"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Key != "restrictions/allowCamera" || len(entries[0].Candidates) != 1 || *entries[0].Candidates[0].Priority != 20 || *entries[0].Candidates[0].SelectorRevision != 7 || *entries[0].Candidates[0].PriorityRevision != 9 {
		t.Fatalf("carried claims = %+v", entries)
	}
}

func TestCarryForwardRequiresCurrentPriorityRevision(t *testing.T) {
	t.Parallel()
	priority := 10
	selectorRevision := int64(7)
	_, err := CarryForward([]CarriedClaim{{
		Key: "restrictions/allowCamera",
		Candidate: layering.Candidate{
			ID: "accepted", Revision: 3, Selector: "group", SelectorRevision: &selectorRevision,
			Priority: &priority, PriorityRevision: int64Pointer(2),
		},
		CurrentRevision: 3, CurrentState: "claim", CurrentPriority: &priority,
	}})
	if !errors.Is(err, ErrCarriedPriorityUnset) {
		t.Fatalf("missing current priority revision error = %v, want %v", err, ErrCarriedPriorityUnset)
	}
}

func int64Pointer(value int64) *int64 { return &value }
