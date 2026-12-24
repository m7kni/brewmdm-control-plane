package fleetconfig

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

func serialGroup(spec string) Resource {
	return Resource{APIVersion: APIVersion, Kind: staticGroup, Key: "studio", DesiredState: "present", Spec: json.RawMessage(spec)}
}

func TestSerialGroupCanonicalForm(t *testing.T) {
	t.Parallel()
	limits := Limits{MaximumTargets: 2}
	_, raw, err := CanonicalizeResource(serialGroup(`{"serialNumbers":["example-b","EXAMPLE-A"],"layerPriority":-5,"name":"Studio"}`), limits)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"spec":{"name":"Studio","layerPriority":-5,"serialNumbers":["EXAMPLE-A","EXAMPLE-B"]}`; !strings.Contains(string(raw), want) {
		t.Fatalf("canonical = %s, want %s", raw, want)
	}
	for name, spec := range map[string]string{
		"repeated in another case": `{"name":"Studio","serialNumbers":["EXAMPLE-A","example-a"]}`,
		"both forms":               `{"name":"Studio","members":[],"serialNumbers":[]}`,
		"neither form":             `{"name":"Studio"}`,
		"priority with members":    `{"name":"Studio","members":[],"layerPriority":1}`,
		"null list":                `{"name":"Studio","serialNumbers":null}`,
		"null priority":            `{"name":"Studio","serialNumbers":[],"layerPriority":null}`,
		"blank":                    `{"name":"Studio","serialNumbers":[""]}`,
		"inner space":              `{"name":"Studio","serialNumbers":["EXAMPLE A"]}`,
		"letter that upper-cases":  `{"name":"Studio","serialNumbers":["exampleı"]}`,
		"too many":                 `{"name":"Studio","serialNumbers":["A","B","C"]}`,
	} {
		if _, _, err := CanonicalizeResource(serialGroup(spec), limits); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(strings.ToUpper(err.Error()), "EXAMPLE") {
			t.Errorf("%s: the refusal %q shows a serial number", name, err)
		}
	}
	if _, err := readGitFile([]byte(`[{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"studio","desiredState":"present","spec":{"name":"Studio","members":[]}}]`), "base/static-groups.json", staticGroup, limits); err == nil {
		t.Error("Git accepted endpoint identifiers, which belong to one installation")
	}
}

// The plan says who joins, leaves and waits, its digest covers that, and a group
// that only waits for devices has nothing to change.
func TestPlannerSerialGroupMembers(t *testing.T) {
	t.Parallel()
	document := serialGroup(`{"name":"Studio","serialNumbers":["A1","B2","C3"]}`)
	bundle := bundleFor(t, Scope{Mode: "partial", Keys: []string{"studio"}}, document)
	plan := func(live string, roster groups.SerialRoster) Plan {
		t.Helper()
		snapshot := snap(bundle)
		if live != "" {
			snapshot.Resources = []LiveResource{liveFrom(t, serialGroup(live))}
		}
		snapshot.rosters = map[string]groups.SerialRoster{"studio": roster}
		got, err := (Planner{}).PlanSnapshot(context.Background(), snapshot, bundle)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidatePlanMembers(got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	check := func(plan Plan, action string, want PlanMembers) {
		t.Helper()
		entry := plan.Entries[0]
		raw, e1 := json.Marshal(entry.Members)
		expected, e2 := json.Marshal(want)
		if e1 != nil || e2 != nil || entry.Action != action || string(raw) != string(expected) {
			t.Fatalf("%s %s, want %s %s", entry.Action, raw, action, expected)
		}
	}
	check(plan("", groups.SerialRoster{Waiting: []string{"C3"}}), "create", PlanMembers{Joining: []string{"A1", "B2"}, Waiting: []string{"C3"}})
	update := plan(`{"name":"Studio","serialNumbers":["A1","D4"]}`, groups.SerialRoster{Waiting: []string{"C3"}, Unidentified: 2})
	check(update, "update", PlanMembers{Joining: []string{"B2"}, Leaving: []string{"D4"}, Waiting: []string{"C3"}, LeavingUnidentified: 2})
	check(plan(`{"name":"Studio","serialNumbers":["A1"]}`, groups.SerialRoster{Waiting: []string{"B2", "C3"}, InSync: true}), "noop", PlanMembers{Waiting: []string{"B2", "C3"}})
	check(plan(`{"name":"Old name","serialNumbers":["A1"]}`, groups.SerialRoster{Waiting: []string{"B2", "C3"}, InSync: true}), "update", PlanMembers{Waiting: []string{"B2", "C3"}})

	for name, removals := range map[string][]PlanAppRemoval{
		"a device that stays": {{BundleIdentifier: "com.example.app", SerialNumbers: []string{"A1"}}},
		"no device":           {{BundleIdentifier: "com.example.app"}},
		"too many unnamed":    {{BundleIdentifier: "com.example.app", Unidentified: 3}},
		"one app twice":       {{BundleIdentifier: "com.example.app", Unidentified: 1}, {BundleIdentifier: "com.example.app", Unidentified: 1}},
	} {
		altered, members := update, *update.Entries[0].Members
		members.AppRemovals = removals
		altered.Entries = []PlanEntry{update.Entries[0]}
		altered.Entries[0].Members = &members
		if ValidatePlanMembers(altered) == nil {
			t.Errorf("%s: a saved plan with that app removal was accepted", name)
		}
	}

	// Only an App Store assignment that ends has app removals of its own.
	entry := func(kind, state string) PlanEntry {
		return PlanEntry{Kind: kind, Key: "notes", After: []byte(`{"apiVersion":"config.brewmdm.io/v2","kind":"` + kind + `","key":"notes","desiredState":"` + state + `"}`)}
	}
	removes := func(entry PlanEntry, removals ...PlanAppRemoval) error {
		entry.Members = &PlanMembers{AppRemovals: removals}
		return ValidatePlanMembers(Plan{Entries: []PlanEntry{entry}})
	}
	one := PlanAppRemoval{BundleIdentifier: "com.example.app", SerialNumbers: []string{"A1"}, Unidentified: 1}
	if err := removes(entry(gitAppStoreAssignment, "absent"), one); err != nil {
		t.Errorf("an assignment that ends cannot name its removal: %v", err)
	}
	for name, err := range map[string]error{
		"an assignment that stays":    removes(entry(gitAppStoreAssignment, "present"), one),
		"a package that is withdrawn": removes(entry(gitPackageAssignment, "absent"), one),
		"an empty list":               removes(entry(gitAppStoreAssignment, "absent")),
		"no device":                   removes(entry(gitAppStoreAssignment, "absent"), PlanAppRemoval{BundleIdentifier: "com.example.app"}),
		"one app twice":               removes(entry(gitAppStoreAssignment, "absent"), one, one),
	} {
		if err == nil {
			t.Errorf("%s: a saved plan with that app removal was accepted", name)
		}
	}

	if enrolled := plan(`{"name":"Studio","serialNumbers":["A1","D4"]}`, groups.SerialRoster{Unidentified: 2}); enrolled.PlanDigest == update.PlanDigest {
		t.Fatal("a waiting device that enrols does not change the plan digest")
	}
	for name, change := range map[string]func(*PlanEntry){
		"hidden":          func(entry *PlanEntry) { entry.Members = nil },
		"wrong departure": func(entry *PlanEntry) { entry.Members = &PlanMembers{Joining: []string{"B2"}, Waiting: []string{"C3"}} },
	} {
		altered := update
		altered.Entries = []PlanEntry{update.Entries[0]}
		change(&altered.Entries[0])
		if ValidatePlanMembers(altered) == nil {
			t.Errorf("%s: a saved plan with altered member changes was accepted", name)
		}
	}
	other := bundleFor(t, Scope{Mode: "partial", Keys: []string{"base"}}, present("base"))
	got, err := (Planner{}).PlanSnapshot(context.Background(), snap(other), other)
	if err != nil || !reflect.DeepEqual(got.Entries[0].Members, (*PlanMembers)(nil)) {
		t.Fatalf("another kind has member changes: %+v %v", got.Entries, err)
	}
}

// An assignment may name a static group beside it, but not another kind of group
// or one that the same commit deletes.
func TestGitAssignmentGroupInTheSameRepository(t *testing.T) {
	t.Parallel()
	assignment := Document{Path: "a", Resource: Resource{Kind: gitProfileAssignment, Key: "wifi", DesiredState: "present", Spec: json.RawMessage(`{"groupKey":"studio","payloadIdentifier":"com.example.wifi","revision":1,"contentDigest":""}`)}}
	for name, test := range map[string]struct {
		kind, state string
		valid       bool
	}{"static": {staticGroup, "present", true}, "dynamic": {gitDynamicGroup, "present", false}, "deleted": {staticGroup, "absent", false}} {
		layer := gitLayer{"wifi": assignment, "studio": {Path: "g", Resource: Resource{Kind: test.kind, Key: "studio", DesiredState: test.state}}}
		if err := validateGitAssignmentSlots(layer); (err == nil) != test.valid {
			t.Errorf("%s group: %v", name, err)
		}
	}
}
