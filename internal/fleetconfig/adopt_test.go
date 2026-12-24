package fleetconfig

import (
	"encoding/json"
	"testing"
)

const (
	adoptGroupID  = "22222222-2222-4222-8222-222222222222"
	otherGroupID  = "33333333-3333-4333-8333-333333333333"
	adoptFrom     = "imported-staticgroup-" + adoptGroupID
	adoptGroupKey = "engineering"
)

func adoptBundle(t *testing.T, key string, refs ...AdoptRef) (ValidatedBundle, error) {
	t.Helper()
	group := Resource{APIVersion: APIVersion, Kind: "StaticGroup", Key: key, DesiredState: "present", Spec: json.RawMessage(`{"name":"Engineering","members":[]}`)}
	b := bundleFor(t, Scope{Mode: "complete"}, group, present("base"))
	b.Fleet.Adopt = refs
	raw, err := CanonicalJSON(b.Fleet)
	if err != nil {
		t.Fatal(err)
	}
	return (Codec{Limits: Limits{MaximumTargets: 100}}).DecodeAndCanonicalize(Input{Root: File{Path: "fleet.json", Content: raw}, Files: b.Files})
}

func TestAdoptionBindsOnlyDeclaredGroups(t *testing.T) {
	bound, err := adoptBundle(t, adoptGroupKey, AdoptRef{adoptGroupKey, adoptFrom})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := adoptBundle(t, adoptGroupKey)
	if err != nil || plain.BundleDigest == bound.BundleDigest {
		t.Fatalf("the bundle digest does not cover the adoption: %v", err)
	}
	for name, test := range map[string]struct {
		key  string
		refs []AdoptRef
	}{
		"undeclared key":  {adoptGroupKey, []AdoptRef{{"missing", adoptFrom}}},
		"not a group":     {adoptGroupKey, []AdoptRef{{"base", "imported-brewfile-" + adoptGroupID}}},
		"another kind":    {adoptGroupKey, []AdoptRef{{adoptGroupKey, "imported-dynamicgroup-" + adoptGroupID}}},
		"a group's name":  {adoptGroupKey, []AdoptRef{{adoptGroupKey, "engineering-old"}}},
		"one key twice":   {adoptGroupKey, []AdoptRef{{adoptGroupKey, adoptFrom}, {adoptGroupKey, "imported-staticgroup-" + otherGroupID}}},
		"an imported key": {"imported-staticgroup-" + otherGroupID, []AdoptRef{{"imported-staticgroup-" + otherGroupID, adoptFrom}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := adoptBundle(t, test.key, test.refs...)
			requireCode(t, err, "invalid-request")
		})
	}
}

func TestPlannerShowsAdoptionEvenWithoutAContentChange(t *testing.T) {
	b, err := adoptBundle(t, adoptGroupKey, AdoptRef{adoptGroupKey, adoptFrom})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range b.Documents {
		if d.Resource.Key != adoptGroupKey {
			continue
		}
		for adopting, want := range map[bool]string{true: "adopt", false: "noop"} {
			s := snap(b)
			live := liveFrom(t, d.Resource)
			live.adopting = adopting
			s.Resources = []LiveResource{live}
			plan, err := (Planner{}).PlanSnapshot(t.Context(), s, b)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range plan.Entries {
				if entry.Key == adoptGroupKey && (entry.Action != want || entry.Before == nil || entry.ObservedRevision == nil) {
					t.Fatalf("adopting=%v entry=%+v", adopting, entry)
				}
			}
		}
	}
}

func TestAdoptionNeverMovesABinding(t *testing.T) {
	documents := []Document{{Resource: Resource{Kind: "StaticGroup", Key: adoptGroupKey, DesiredState: "present"}}}
	refs := []AdoptRef{{adoptGroupKey, adoptFrom}}
	keys := persistedKeys{}
	adopting, err := keys.adopt(refs, documents)
	if err != nil || !adopting[adoptGroupID] || keys.key("group", "StaticGroup", adoptGroupID) != adoptGroupKey {
		t.Fatalf("free group: %v %v %v", adopting, keys, err)
	}
	// Apply persists the binding, then plans the same bundle again.
	adopting, err = keys.adopt(refs, documents)
	if err != nil || len(adopting) != 0 {
		t.Fatalf("satisfied binding: %v %v", adopting, err)
	}
	for name, keys := range map[string]persistedKeys{
		"the group has another key": {"group\x00" + adoptGroupID: "platform"},
		"the key has another group": {"group\x00" + otherGroupID: adoptGroupKey},
		"the key is not a group's":  {"brewfile\x00" + otherGroupID: adoptGroupKey},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := keys.adopt(refs, documents)
			requireCode(t, err, "identity-kind-conflict")
			requireCode(t, staleAdoption(refs, err), "stale-plan")
			requireCode(t, staleAdoption(nil, err), "identity-kind-conflict")
		})
	}
}

func TestGitPlanRequestNamesEachAdoptedKey(t *testing.T) {
	for raw, want := range map[string]int{
		`{"source":"connection"}`:                           0,
		`{"source":"connection","adopt":["macs","shared"]}`: 2,
	} {
		if keys, ok := DecodeGitPlanRequest([]byte(raw)); !ok || len(keys) != want {
			t.Errorf("%s = %v %v", raw, keys, ok)
		}
	}
	for _, raw := range []string{
		`{"source":"connection","adopt":[]}`,
		`{"source":"connection","adopt":true}`,
		`{"source":"connection","adopt":["macs","macs"]}`,
		`{"source":"connection","adopt":["All Macs"]}`,
		`{"source":"connection","environment":"prod"}`,
	} {
		if _, ok := DecodeGitPlanRequest([]byte(raw)); ok {
			t.Errorf("accepted %s", raw)
		}
	}
}
