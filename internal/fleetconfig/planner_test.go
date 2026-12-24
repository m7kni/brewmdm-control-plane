package fleetconfig

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func bundleFor(t *testing.T, scope Scope, resources ...Resource) ValidatedBundle {
	t.Helper()
	fleet := Fleet{APIVersion: APIVersion, Kind: "Fleet", Instance: "11111111-1111-4111-8111-111111111111", SourceRevision: "0123456789abcdef0123456789abcdef01234567", Scope: scope, Resources: []ResourceRef{}}
	in := Input{Files: []File{}}
	for _, r := range resources {
		raw, e := CanonicalJSON(r)
		if e != nil {
			t.Fatal(e)
		}
		path := directories[r.Kind] + r.Key + ".json"
		in.Files = append(in.Files, File{Path: path, Content: raw})
		fleet.Resources = append(fleet.Resources, ResourceRef{Path: path, SHA256: hashHex(raw)})
	}
	raw, e := CanonicalJSON(fleet)
	if e != nil {
		t.Fatal(e)
	}
	in.Root = File{Path: "fleet.json", Content: raw}
	b, e := (Codec{Limits: Limits{MaximumTargets: 100}}).DecodeAndCanonicalize(in)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func absent(key string) Resource {
	return Resource{APIVersion: APIVersion, Kind: "Brewfile", Key: key, DesiredState: "absent"}
}
func present(key string) Resource {
	return Resource{APIVersion: APIVersion, Kind: "Brewfile", Key: key, DesiredState: "present", Spec: json.RawMessage(`{"name":"Base","entries":[{"kind":"brew","value":"git"}],"authoritative":false}`)}
}
func snap(b ValidatedBundle) *Snapshot {
	return &Snapshot{Instance: b.Fleet.Instance, Scope: b.Fleet.Scope, GeneratedAt: time.Date(2026, 9, 22, 0, 0, 0, 0, time.UTC)}
}
func liveFrom(t *testing.T, r Resource) LiveResource {
	t.Helper()
	r, raw, e := CanonicalizeResource(r, Limits{MaximumTargets: 100})
	if e != nil {
		t.Fatal(e)
	}
	return LiveResource{Kind: r.Kind, Key: r.Key, Revision: 7, Canonical: raw}
}
func requireCode(t *testing.T, e error, code string) {
	t.Helper()
	var fe Error
	if !errors.As(e, &fe) || fe.Code != code {
		t.Fatalf("got %v, want %s", e, code)
	}
}
func TestPlannerSelectionAndActionTable(t *testing.T) {
	for _, test := range []struct {
		name   string
		doc    Resource
		exists bool
		action string
	}{{"create", present("base"), false, "create"}, {"missing absent", absent("base"), false, "noop"}, {"equal", present("base"), true, "noop"}, {"delete", absent("base"), true, "delete"}, {"changed", func() Resource {
		r := present("base")
		r.Spec = json.RawMessage(strings.ReplaceAll(string(r.Spec), "Base", "Changed"))
		return r
	}(), true, "update"}} {
		t.Run(test.name, func(t *testing.T) {
			b := bundleFor(t, Scope{Mode: "partial", Keys: []string{"base"}}, test.doc)
			s := snap(b)
			if test.exists {
				s.Resources = []LiveResource{liveFrom(t, present("base"))}
			}
			p, e := (Planner{}).PlanSnapshot(context.Background(), s, b)
			if e != nil {
				t.Fatal(e)
			}
			if len(p.Entries) != 1 || p.Entries[0].Action != test.action || p.Entries[0].After == nil || (p.Entries[0].Before != nil) != test.exists || (p.Entries[0].ObservedRevision != nil) != test.exists {
				t.Fatalf("wrong action/nullable columns: %+v", p.Entries)
			}
		})
	}
	b := bundleFor(t, Scope{Mode: "partial", Keys: []string{"base"}})
	s := snap(b)
	_, e := (Planner{}).PlanSnapshot(context.Background(), s, b)
	requireCode(t, e, "not-found")
	s.Resources = []LiveResource{liveFrom(t, present("base")), liveFrom(t, present("outside"))}
	p, e := (Planner{}).PlanSnapshot(context.Background(), s, b)
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Entries) != 1 || p.Entries[0].Action != "unmanaged" || p.Entries[0].Path != "resources/brewfiles/base--base.json" || p.Entries[0].After != nil {
		t.Fatalf("%+v", p.Entries)
	}
	old := p.ObservedStateDigest
	s.Resources[1].Revision++
	p, e = (Planner{}).PlanSnapshot(context.Background(), s, b)
	if e != nil || p.ObservedStateDigest != old {
		t.Fatal("outside selection entered digest", e)
	}
	s.Resources[0].Revision++
	p, e = (Planner{}).PlanSnapshot(context.Background(), s, b)
	if e != nil || p.ObservedStateDigest == old {
		t.Fatal("omitted selected resource not observed", e)
	}
}
func TestPlannerIdentityAndDependencies(t *testing.T) {
	b := bundleFor(t, Scope{Mode: "complete"}, absent("base"))
	s := snap(b)
	s.Resources = []LiveResource{{Kind: "StaticGroup", Key: "base", Revision: 1, Canonical: []byte(`{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"base","desiredState":"present","spec":{"name":"Base","members":[]}}`)}}
	_, e := (Planner{}).PlanSnapshot(context.Background(), s, b)
	requireCode(t, e, "identity-kind-conflict")
	r := Resource{APIVersion: APIVersion, Kind: "StaticGroup", Key: "group", DesiredState: "present", Spec: json.RawMessage(`{"name":"Group","members":["22222222-2222-4222-8222-222222222222"]}`)}
	b = bundleFor(t, Scope{Mode: "complete"}, r)
	s = snap(b)
	_, e = (Planner{}).PlanSnapshot(context.Background(), s, b)
	requireCode(t, e, "unrepresentable-resource")
	rev := uint64(3)
	dep := Observation{Class: "dependency", Kind: "Endpoint", Key: "22222222-2222-4222-8222-222222222222", Exists: true, ObservedRevision: &rev, CanonicalObservation: []byte(`{"state":"active"}`)}
	s.Dependencies = []Observation{dep, dep}
	p, e := (Planner{}).PlanSnapshot(context.Background(), s, b)
	if e != nil {
		t.Fatal(e)
	}
	s.Dependencies = s.Dependencies[:1]
	p2, e := (Planner{}).PlanSnapshot(context.Background(), s, b)
	if e != nil || p.PlanDigest != p2.PlanDigest {
		t.Fatal("dependency dedup failed", e)
	}
	other := uint64(4)
	dep.ObservedRevision = &other
	s.Dependencies = append(s.Dependencies, dep)
	_, e = (Planner{}).PlanSnapshot(context.Background(), s, b)
	requireCode(t, e, "unavailable")
}
func TestEmptyPlanWireArraysAndNullableColumns(t *testing.T) {
	b := bundleFor(t, Scope{Mode: "complete"})
	p, e := (Planner{}).PlanSnapshot(context.Background(), snap(b), b)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := CanonicalJSON(p)
	if e != nil || !strings.Contains(string(raw), `"entries":[]`) {
		t.Fatalf("%s %v", raw, e)
	}
	b = bundleFor(t, Scope{Mode: "complete"}, absent("base"))
	p, e = (Planner{}).PlanSnapshot(context.Background(), snap(b), b)
	if e != nil {
		t.Fatal(e)
	}
	raw, e = CanonicalJSON(p)
	if e != nil || !strings.Contains(string(raw), `"before":null,"after":"`) || !strings.Contains(string(raw), `"observedRevision":null`) {
		t.Fatalf("%s %v", raw, e)
	}
}
