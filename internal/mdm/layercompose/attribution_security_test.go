package layercompose

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

func TestPreexistingGroupClaimNewlyMatchedAttributesMembershipNotAuthoring(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	group := uuid.New()
	priority := int64(4)
	after := []layering.Selected{{Key: "opaque/profile/com.example.preexisting", Desired: "present", Source: layering.Source{AssignmentID: id.String(), SelectorKind: "group", SelectorID: group.String(), Revision: 1}}}
	input := claimInput{AssignmentID: id, Revision: 1, SelectorKind: "group", SelectorID: group, SelectorRevision: &priority}
	causes := attributeChanges(nil, after, nil, []claimInput{input}, map[uuid.UUID]currentClaimState{id: {revision: 1, state: "claim", preexisting: true}}, "live", "live", "v1", "v1")
	if !causeKind(causes, "membership") || causeKind(causes, "authoring") {
		t.Fatalf("preexisting group grant misattributed: %+v", causes)
	}
}
func TestLiveCorrelationSwitchAttributesAgentIdentity(t *testing.T) {
	t.Parallel()
	old := uuid.New()
	next := uuid.New()
	before := []layering.Selected{{Key: "opaque/profile/com.example.same", Desired: "present", Source: layering.Source{AssignmentID: uuid.NewString()}}}
	causes := attributeChanges(before, before, nil, nil, nil, "live", "live", "v1", "v1", old.String(), next.String())
	if !causeKind(causes, "correlation") {
		t.Fatalf("live agent switch has no correlation cause: %+v", causes)
	}
}
func TestCauseOrderStableAcrossClaimantMapIteration(t *testing.T) {
	t.Parallel()
	a, b := uuid.New(), uuid.New()
	group := uuid.New()
	priority := int64(4)
	result := []layering.Selected{{Key: "opaque/profile/com.example.tied", Desired: "present", Source: layering.Source{AssignmentID: a.String(), SelectorKind: "group", SelectorID: group.String(), Revision: 1}, SuppressedSources: []layering.Source{{AssignmentID: b.String(), SelectorKind: "group", SelectorID: group.String(), Revision: 1}}}}
	inputs := []claimInput{{AssignmentID: a, Revision: 1, SelectorKind: "group", SelectorID: group, SelectorRevision: &priority}, {AssignmentID: b, Revision: 1, SelectorKind: "group", SelectorID: group, SelectorRevision: &priority}}
	states := map[uuid.UUID]currentClaimState{a: {revision: 1, state: "claim", preexisting: true}, b: {revision: 1, state: "claim", preexisting: true}}
	var first string
	for i := 0; i < 100; i++ {
		causes := attributeChanges(nil, result, nil, inputs, states, "live", "live", "v1", "v1")
		raw, _ := json.Marshal(causes)
		if i == 0 {
			first = string(raw)
		} else if first != string(raw) {
			t.Fatalf("cause digest order changes: first=%s next=%s", first, raw)
		}
	}
}

func causeKind(items []map[string]any, kind string) bool {
	for _, item := range items {
		if item["kind"] == kind {
			return true
		}
	}
	return false
}
