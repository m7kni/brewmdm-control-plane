package fleetconfig

import (
	"encoding/json"
	"strings"
	"testing"
)

func assignmentResource(revision string) Resource {
	return Resource{APIVersion: APIVersion, Kind: gitProfileAssignment, Key: "office-wifi", DesiredState: "present",
		Spec: json.RawMessage(`{"groupKey":"office","payloadIdentifier":"com.example.wifi","revision":` + revision + `,"contentDigest":"` + strings.Repeat("a", 64) + `"}`)}
}

func TestPlannerAssignmentActions(t *testing.T) {
	b := bundleFor(t, Scope{Mode: "partial", Keys: []string{"office-wifi"}}, assignmentResource("2"))
	observed, err := CanonicalJSON(assignmentObservation{GroupID: adoptGroupID, ProfileID: otherGroupID})
	if err != nil {
		t.Fatal(err)
	}
	revision := uint64(2)
	target := Observation{Class: "dependency", Kind: assignmentDependency, Key: "office-wifi", Exists: true, ObservedRevision: &revision, CanonicalObservation: observed}
	for name, test := range map[string]struct {
		live      string
		withdrawn bool
		want      string
	}{
		"new":                       {"", false, "create"},
		"same pin":                  {"2", false, "noop"},
		"earlier pin":               {"1", false, "update"},
		"same pin, since withdrawn": {"2", true, "update"},
	} {
		t.Run(name, func(t *testing.T) {
			s := snap(b)
			s.Dependencies = []Observation{target}
			if test.live != "" {
				live := liveFrom(t, assignmentResource(test.live))
				live.withdrawn = test.withdrawn
				s.Resources = []LiveResource{live}
			}
			plan, err := (Planner{}).PlanSnapshot(t.Context(), s, b)
			if err != nil || len(plan.Entries) != 1 || plan.Entries[0].Action != test.want {
				t.Fatalf("plan = %+v %v, want %s", plan.Entries, err, test.want)
			}
		})
	}
	// Without a resolved local group and profile there is nothing to apply.
	_, err = (Planner{}).PlanSnapshot(t.Context(), snap(b), b)
	requireCode(t, err, "unrepresentable-resource")
}

func TestProfileAssignmentRemovalIsNotAdmitted(t *testing.T) {
	r := assignmentResource("1")
	r.DesiredState, r.Spec = "absent", nil
	_, _, err := CanonicalizeResource(r, Limits{MaximumTargets: 1})
	requireCode(t, err, "invalid-request")
}
