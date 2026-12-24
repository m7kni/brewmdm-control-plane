package fleetconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestDynamicRuleUsesAuthoritativeCanonicalizer(t *testing.T) {
	r := Resource{APIVersion: APIVersion, Kind: "DynamicGroup", Key: "macs", DesiredState: "present", Spec: json.RawMessage(`{"name":"Macs","rule":{"all":[{"predicate":{"fact":"last_seen_age","op":"greater_than","value":"00060"}},{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}},{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}}]}}`)}
	_, raw, e := CanonicalizeResource(r, Limits{MaximumTargets: 100})
	if e != nil {
		t.Fatal(e)
	}
	want := `{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"macs","desiredState":"present","spec":{"name":"Macs","rule":{"all":[{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}},{"predicate":{"fact":"last_seen_age","op":"greater_than","value":"60"}}]}}}`
	if string(raw) != want {
		t.Fatalf("%s", raw)
	}
	leaf := `{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}}`
	for _, rule := range []string{`{"all":[` + strings.TrimSuffix(strings.Repeat(leaf+",", 33), ",") + `]}`, strings.Repeat(`{"not":`, 8) + leaf + strings.Repeat(`}`, 8)} {
		r.Spec = json.RawMessage(`{"name":"Macs","rule":` + rule + `}`)
		_, _, e := CanonicalizeResource(r, Limits{MaximumTargets: 100})
		requireCode(t, e, "invalid-request")
	}
}
func TestBundleBoundsAndDuplicateGlobalIdentity(t *testing.T) {
	c := Codec{Limits: Limits{MaximumTargets: 100}}
	base := Input{Root: File{Path: "fleet.json", Content: []byte(katRoot)}, Files: []File{{Path: "resources/brewfiles/base--base.json", Content: []byte(katResource)}}}
	for _, in := range []Input{{Root: File{Path: "fleet.json", Content: make([]byte, 1048577)}}, {Root: base.Root, Files: []File{{Content: make([]byte, fleetBounds.ResourceBytes+1)}}}, {Root: base.Root, Files: make([]File, 257)}, {Root: base.Root, Files: func() []File {
		fs := make([]File, 8)
		for i := range fs {
			fs[i] = File{Content: make([]byte, 1048576)}
		}
		return fs
	}()}} {
		_, e := c.DecodeAndCanonicalize(in)
		requireCode(t, e, "invalid-request")
	}
	// Two legal paths and two kinds may not claim one global key.
	for _, crossKind := range []bool{false, true} {
		a := absent("shared")
		d := a
		if crossKind {
			d.Kind = "DynamicGroup"
		}
		files := []File{}
		refs := []ResourceRef{}
		for i, r := range []Resource{a, d} {
			raw, e := CanonicalJSON(r)
			if e != nil {
				t.Fatal(e)
			}
			p := fmt.Sprintf("%sfile%d.json", directories[r.Kind], i)
			files = append(files, File{Path: p, Content: raw})
			refs = append(refs, ResourceRef{Path: p, SHA256: hashHex(raw)})
		}
		var fleet Fleet
		if json.Unmarshal(base.Root.Content, &fleet) != nil {
			t.Fatal("fixture")
		}
		fleet.Resources = refs
		root, e := CanonicalJSON(fleet)
		if e != nil {
			t.Fatal(e)
		}
		_, e = c.DecodeAndCanonicalize(Input{Root: File{Path: "fleet.json", Content: root}, Files: files})
		requireCode(t, e, "invalid-request")
	}
}
func TestPlanScopeDoesNotAliasBundleAndDeletingReferencedPair(t *testing.T) {
	b := bundleFor(t, Scope{Mode: "partial", Keys: []string{"base"}}, present("base"))
	s := snap(b)
	p, e := (Planner{}).PlanSnapshot(context.Background(), s, b)
	if e != nil {
		t.Fatal(e)
	}
	p.Scope.Keys[0] = "changed"
	if b.Fleet.Scope.Keys[0] != "base" {
		t.Fatal("plan scope aliases bundle")
	}
	b.Fleet.Scope.Keys[0] = "other"
	if p.Scope.Keys[0] != "changed" {
		t.Fatal("bundle scope aliases plan")
	}
	group := Resource{APIVersion: APIVersion, Kind: "StaticGroup", Key: "group", DesiredState: "present", Spec: json.RawMessage(`{"name":"Group","members":[]}`)}
	brew := present("base")
	brew.Spec = json.RawMessage(`{"name":"Base","entries":[{"kind":"brew","value":"git"}],"authoritative":false,"target":{"kind":"StaticGroup","key":"group","revision":4,"priority":20}}`)
	goneGroup := group
	goneGroup.DesiredState = "absent"
	goneGroup.Spec = nil
	b = bundleFor(t, Scope{Mode: "complete"}, absent("base"), goneGroup)
	s = snap(b)
	s.Resources = []LiveResource{liveFrom(t, group), liveFrom(t, brew)}
	rev := uint64(4)
	s.Dependencies = []Observation{{Class: "dependency", Kind: "GroupRevision", Key: "group@4", Exists: true, ObservedRevision: &rev, CanonicalObservation: []byte(`{"membershipDigest":"0000000000000000000000000000000000000000000000000000000000000000"}`)}}
	p, e = (Planner{}).PlanSnapshot(context.Background(), s, b)
	if e != nil {
		t.Fatal("deleting selected pair must not resolve before references against absent after state", e)
	}
	for _, entry := range p.Entries {
		if entry.Action != "delete" {
			t.Fatal(entry.Action)
		}
	}
	// Updating away from the target also does not erase the before-state witness.
	b = bundleFor(t, Scope{Mode: "complete"}, present("base"), goneGroup)
	s.Scope = b.Fleet.Scope
	p, e = (Planner{}).PlanSnapshot(context.Background(), s, b)
	if e != nil {
		t.Fatal(e)
	}
	if p.Entries[1].Action != "update" {
		t.Fatal(p.Entries)
	}
	b = bundleFor(t, Scope{Mode: "partial", Keys: []string{"base"}}, brew)
	s.Scope = b.Fleet.Scope
	_, e = (Planner{}).PlanSnapshot(context.Background(), s, b)
	requireCode(t, e, "unrepresentable-resource")
}

func TestEmptyBrewfileIsExplicitAndCanonical(t *testing.T) {
	resource := Resource{APIVersion: APIVersion, Kind: "Brewfile", Key: "base", DesiredState: "present", Spec: json.RawMessage(`{"name":"Base","entries":[],"authoritative":false}`)}
	_, raw, err := CanonicalizeResource(resource, Limits{MaximumTargets: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"entries":[]`) {
		t.Fatalf("empty present resource lost: %s", raw)
	}
	for _, invalidSpec := range []string{`{"name":"Base","authoritative":false}`, `{"name":"Base","entries":null,"authoritative":false}`} {
		resource.Spec = json.RawMessage(invalidSpec)
		_, _, err := CanonicalizeResource(resource, Limits{MaximumTargets: 100})
		if err == nil {
			t.Fatalf("accepted missing/null entries: %s", invalidSpec)
		}
	}
}
