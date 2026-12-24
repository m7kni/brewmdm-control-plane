package fleetconfig

import (
	"context"
	"encoding/json"
	"testing"
)

// The digest covers a note, and a saved plan cannot carry one that its own
// documents rule out.
func TestSavedPlanNotes(t *testing.T) {
	t.Parallel()
	document := func(kind, spec string) Resource {
		return Resource{APIVersion: APIVersion, Kind: kind, Key: "one", DesiredState: "present", Spec: json.RawMessage(spec)}
	}
	canonical := func(resource Resource) []byte {
		t.Helper()
		_, raw, err := CanonicalizeResource(resource, Limits{MaximumTargets: 1})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	group := func(name, architecture string) Resource {
		return document(dynamicGroup, `{"name":"`+name+`","rule":{"predicate":{"fact":"architecture","op":"equals","value":"`+architecture+`"}}}`)
	}
	editor := func(needs string) Resource {
		return document(gitPackageAssignment, `{"groupKey":"office","installerIdentifier":"com.example.editor","versionPolicy":"follow-approved"`+needs+`}`)
	}
	const library, runtime = `,"prerequisiteInstallerIdentifier":"com.example.library"`, `,"prerequisiteInstallerIdentifier":"com.example.runtime"`
	for name, test := range map[string]struct {
		action        string
		before, after Resource
		notes         []string
		valid         bool
	}{
		"new rule":                    {"update", group("Macs", "arm64"), group("Macs", "x86_64"), []string{NoteLaterAppRemovals}, true},
		"adopted with a new rule":     {"adopt", group("Macs", "arm64"), group("Macs", "x86_64"), []string{NoteLaterAppRemovals}, true},
		"same rule":                   {"update", group("Macs", "arm64"), group("Renamed", "arm64"), []string{NoteLaterAppRemovals}, false},
		"no change":                   {"noop", group("Macs", "arm64"), group("Macs", "x86_64"), []string{NoteLaterAppRemovals}, false},
		"rule note on a package":      {"update", editor(library), editor(""), []string{NoteLaterAppRemovals}, false},
		"same requirement":            {"update", editor(library), editor(library), []string{NoteRequirementAddedAgain}, true},
		"another requirement":         {"update", editor(library), editor(runtime), []string{NoteRequirementAddedAgain}, false},
		"no requirement":              {"update", editor(""), editor(""), []string{NoteRequirementAddedAgain}, false},
		"requirement note on a group": {"update", group("Macs", "arm64"), group("Macs", "x86_64"), []string{NoteRequirementAddedAgain}, false},
		"twice":                       {"update", editor(library), editor(library), []string{NoteRequirementAddedAgain, NoteRequirementAddedAgain}, false},
		"unknown":                     {"update", editor(library), editor(library), []string{"other"}, false},
		"none":                        {"update", group("Macs", "arm64"), group("Macs", "x86_64"), nil, true},
	} {
		entry := PlanEntry{Kind: test.after.Kind, Key: "one", Action: test.action, Before: canonical(test.before), After: canonical(test.after), Notes: test.notes}
		if err := ValidatePlanNotes(Plan{Entries: []PlanEntry{entry}}); (err == nil) != test.valid {
			t.Errorf("%s: saved plan = %v, want valid %v", name, err, test.valid)
		}
	}

	bundle := bundleFor(t, Scope{Mode: "partial", Keys: []string{"one"}}, group("Macs", "x86_64"))
	digest := func(notes map[string][]string) string {
		t.Helper()
		snapshot := snap(bundle)
		snapshot.Resources, snapshot.notes = []LiveResource{liveFrom(t, group("Macs", "arm64"))}, notes
		plan, err := (Planner{}).PlanSnapshot(context.Background(), snapshot, bundle)
		if err != nil {
			t.Fatal(err)
		}
		return plan.PlanDigest
	}
	if digest(nil) == digest(map[string][]string{"one": {NoteLaterAppRemovals}}) {
		t.Fatal("the plan digest does not cover a note")
	}
}
