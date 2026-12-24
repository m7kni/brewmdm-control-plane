package layering

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestPublishedVectors(t *testing.T) {
	data, err := os.ReadFile("../../../docs/mdm-profile-layering.md")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(string(data), "```csv\n")
	if len(parts) != 2 {
		t.Fatal("expected one CSV table")
	}
	rows, err := csv.NewReader(strings.NewReader(strings.Split(parts[1], "\n```")[0])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 13 {
		t.Fatalf("want 12 published vectors, got %d", len(rows)-1)
	}
	for _, row := range rows[1:] {
		row := row
		t.Run(row[0], func(t *testing.T) {
			var candidates []Candidate
			var target Target
			if err := json.Unmarshal([]byte(row[2]), &candidates); err != nil {
				t.Fatal(err)
			}
			var wire map[string]json.RawMessage
			if err := json.Unmarshal([]byte(row[3]), &wire); err != nil {
				t.Fatal(err)
			}
			if raw := wire["priorEffective"]; len(raw) > 0 {
				var prior Effective
				if err := json.Unmarshal(raw, &prior); err != nil {
					t.Fatal(err)
				}
				encoded, _ := json.Marshal(map[string]Effective{row[1]: prior})
				wire["priorEffective"] = encoded
			}
			encoded, _ := json.Marshal(wire)
			if err := json.Unmarshal(encoded, &target); err != nil {
				t.Fatal(err)
			}
			got := Evaluate([]Entry{{Key: row[1], Candidates: candidates}}, target)
			if got.Status != row[4] {
				t.Fatalf("status: got %q want %q", got.Status, row[4])
			}
			if got.RetainedGeneration != decode[int64](t, row[9]) {
				t.Fatalf("retained generation: %d", got.RetainedGeneration)
			}
			if got.Status == "selected" {
				entry := got.Entries[0]
				if entry.Desired != decode[string](t, row[5]) || !jsonEqual(entry.Value, decode[json.RawMessage](t, row[6])) || entry.DesiredRoute != decode[string](t, row[8]) {
					t.Fatalf("selected: %+v", entry)
				}
				want := decode[[]Source](t, row[7])
				if !reflect.DeepEqual([]Source{entry.Source}, want) {
					t.Fatalf("source: %+v want %+v", entry.Source, want)
				}
			} else {
				want := decode[[]Source](t, row[7])
				if !reflect.DeepEqual(got.Claimants, want) {
					t.Fatalf("claimants: %+v want %+v", got.Claimants, want)
				}
			}
			if !reflect.DeepEqual(got.Transition, decode[[]string](t, row[10])) {
				t.Fatalf("transition: %v", got.Transition)
			}
			if !jsonEqual(got.Failure, decode[json.RawMessage](t, row[11])) {
				t.Fatalf("failure: %s", got.Failure)
			}
		})
	}
}

func TestStandingProfilePrecedence(t *testing.T) {
	negative := -5
	revision := int64(1)
	fleet := Candidate{ID: "fleet", Revision: 1, Authoring: "profile", Selector: "all-devices", SelectorID: "fleet", Desired: "present", Value: json.RawMessage(`{"valid":true}`)}
	secondFleet := fleet
	secondFleet.ID, secondFleet.SelectorID = "other-fleet", "other-fleet"
	group := Candidate{ID: "group", Revision: 1, Authoring: "profile", Selector: "group", SelectorID: "first-group", Desired: "absent", Priority: &negative, SelectorRevision: &revision}
	other := group
	other.ID, other.SelectorID = "other-group", "second-group"
	device := Candidate{ID: "device", Revision: 1, Authoring: "profile", Selector: "device", SelectorID: "enrolment", Desired: "absent"}
	for _, tc := range []struct {
		name            string
		claims          []Candidate
		winner, desired string
	}{
		{"fleet only", []Candidate{fleet}, "fleet", "present"},
		{"negative group absence beats fleet", []Candidate{fleet, group}, "group", "absent"},
		{"lower fleet tie does not block group", []Candidate{fleet, secondFleet, group}, "group", "absent"},
		{"group tie does not fall back to fleet", []Candidate{fleet, group, other}, "", ""},
		{"lower group tie does not block device absence", []Candidate{fleet, group, other, device}, "device", "absent"},
		{"fleet tie conflicts without a higher claim", []Candidate{fleet, secondFleet}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateC1([]Entry{{Key: "opaque/profile/com.example.fixture", Candidates: tc.claims}}, Target{ProfileRoute: "imperative", RetainedGeneration: 7})
			if tc.winner == "" {
				if got.Status != "conflict" || len(got.Entries) != 0 || got.RetainedGeneration != 7 || len(got.Claimants) != 2 {
					t.Fatalf("top tie must retain prior generation: %+v", got)
				}
				return
			}
			if got.Status != "selected" || len(got.Entries) != 1 || got.Entries[0].Source.AssignmentID != tc.winner || got.Entries[0].Desired != tc.desired || len(got.Entries[0].SuppressedSources) != len(tc.claims)-1 {
				t.Fatalf("wrong standing profile precedence: %+v", got)
			}
		})
	}
}

func decode[T any](t *testing.T, cell string) T {
	t.Helper()
	var v T
	if cell == "null" || cell == "" {
		return v
	}
	if err := json.Unmarshal([]byte(cell), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func jsonEqual(a, b json.RawMessage) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

func TestConflictBlocksWholeGeneration(t *testing.T) {
	got := Evaluate([]Entry{
		{Key: "restrictions/allowCamera", Candidates: []Candidate{{ID: "d1", Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "present", Value: json.RawMessage("true")}, {ID: "d2", Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "present", Value: json.RawMessage("false")}}},
		{Key: "restrictions/allowScreenCapture", Candidates: []Candidate{{ID: "d3", Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "present", Value: json.RawMessage("true")}}},
	}, Target{RetainedGeneration: 17, ProfileRoute: "imperative"})
	if got.Status != "conflict" || len(got.Entries) != 0 || got.RetainedGeneration != 17 {
		t.Fatalf("partial generation: %+v", got)
	}
}

func TestC1RefusesCrossAuthoringBeforeDelivery(t *testing.T) {
	profile := Candidate{ID: "profile", Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`)}
	entry := Entry{Key: "restrictions/allowCamera", Candidates: []Candidate{profile}}
	prior := Target{ProfileRoute: "imperative", RetainedGeneration: 3, PriorEffective: map[string]Effective{entry.Key: {Kind: "native-declaration", Generation: 3}}}
	if result := EvaluateC1([]Entry{entry}, prior); result.Status != "rejected-handoff-unsupported" || result.RetainedGeneration != 3 || len(result.Entries) != 0 {
		t.Fatalf("cross-authoring handoff entered C1 delivery: %+v", result)
	}
	native := profile
	native.Authoring = "native-declaration"
	if result := EvaluateC1([]Entry{{Key: entry.Key, Candidates: []Candidate{native}}}, Target{RetainedGeneration: 3}); result.Status != "rejected-handoff-unsupported" {
		t.Fatalf("native claimant entered C1: %+v", result)
	}
}

func TestHandoffIsPerKey(t *testing.T) {
	entries := []Entry{
		{Key: "restrictions/allowCamera", Candidates: []Candidate{{ID: "native", Revision: 2, Selector: "device", SelectorID: "device-a", Authoring: "native-declaration", Desired: "present", Value: json.RawMessage(`false`)}}},
		{Key: "restrictions/allowScreenCapture", Candidates: []Candidate{{ID: "profile", Revision: 2, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`)}}},
	}
	prior := Effective{Kind: "profile", Route: "imperative", Generation: 1}
	got := Evaluate(entries, Target{ProfileRoute: "imperative", PriorEffective: map[string]Effective{"restrictions/allowCamera": prior}})
	if got.Status != "selected" || len(got.Entries) != 2 || len(got.Transition) == 0 {
		t.Fatalf("per-key handoff omitted: %+v", got)
	}
}

func TestRevisionTriggers(t *testing.T) {
	base := Result{Status: "selected", Entries: []Selected{{Key: "restrictions/allowCamera", Desired: "present", Value: json.RawMessage("false"), Source: Source{AssignmentID: "a", Revision: 1, SelectorKind: "group", SelectorID: "g", SelectorRevision: ptr64(3), GroupPriority: ptrInt(20), AuthoringKind: "profile"}, DesiredRoute: "imperative"}}}
	initial, err := Revision(base, "adapter-v1")
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]func(*Result){
		"value":             func(r *Result) { r.Entries[0].Value = json.RawMessage("true") },
		"source":            func(r *Result) { r.Entries[0].Source.AssignmentID = "b" },
		"presence":          func(r *Result) { r.Entries[0].Desired = "absent"; r.Entries[0].Value = nil },
		"membership":        func(r *Result) { r.Entries[0].Source.SelectorRevision = ptr64(4) },
		"route":             func(r *Result) { r.Entries[0].DesiredRoute = "declarative" },
		"priority revision": func(r *Result) { r.Entries[0].Source.GroupPriorityRevision = ptr64(2) },
	}
	for name, change := range checks {
		t.Run(name, func(t *testing.T) {
			next := cloneResult(t, base)
			change(&next)
			digest, err := Revision(next, "adapter-v1")
			if err != nil || digest == initial {
				t.Fatalf("no generation change: %v", err)
			}
		})
	}
	if digest, _ := Revision(base, "adapter-v2"); digest == initial {
		t.Fatal("adapter change did not advance generation")
	}
	replay := cloneResult(t, base)
	replay.Entries[0].EffectiveRoute = "declarative"
	replay.Entries[0].SuppressedSources = []Source{{AssignmentID: "loser"}}
	if digest, _ := Revision(replay, "adapter-v1"); digest != initial {
		t.Fatal("explanation changed generation")
	}
	if _, err := Revision(Result{Status: "conflict"}, "adapter-v1"); err == nil {
		t.Fatal("conflict acquired revision")
	}
}

func TestAdapterAndReservation(t *testing.T) {
	r, err := NewRegistry("v1")
	if err != nil {
		t.Fatal(err)
	}
	adapter := func([]byte) ([]Claim, error) {
		return []Claim{{Key: "restrictions/allowCamera", Desired: "present", Value: json.RawMessage(`true`)}}, nil
	}
	if err := r.Register("profile", "restrictions", adapter, "restrictions/"); err != nil {
		t.Fatal(err)
	}
	if err := r.Register("native-declaration", "restrictions", adapter, "restrictions/"); err != nil {
		t.Fatal(err)
	}
	if err := r.Seal(true); err != nil {
		t.Fatal(err)
	}
	a, err := r.Claims("profile", "restrictions", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Claims("native-declaration", "restrictions", nil)
	if err != nil || !reflect.DeepEqual(a, b) || a[0].Key != "restrictions/allowCamera" {
		t.Fatalf("keys %v %v %v", a, b, err)
	}
	if _, err := r.Claims("profile", "unknown", nil); err == nil {
		t.Fatal("unknown adapter accepted")
	}
	if err := r.Register("profile", "restrictions", adapter, "restrictions/"); err == nil {
		t.Fatal("duplicate adapter accepted")
	}
	duplicate, _ := NewRegistry("v1")
	if err := duplicate.Register("profile", "duplicate", func([]byte) ([]Claim, error) {
		return []Claim{{Key: "restrictions/allowCamera", Desired: "present", Value: json.RawMessage(`true`)}, {Key: "restrictions/allowCamera", Desired: "present", Value: json.RawMessage(`false`)}}, nil
	}, "restrictions/"); err != nil {
		t.Fatal(err)
	}
	if err := duplicate.Seal(false); err != nil {
		t.Fatal(err)
	}
	if _, err := duplicate.Claims("profile", "duplicate", nil); err == nil {
		t.Fatal("duplicate key accepted")
	}
	for _, c := range []Candidate{{Identifier: "com.brewmdm.profile.fake"}, {DeclarationType: "com.apple.configuration.legacy"}, {References: []string{"com.brewmdm.profile.fake"}}} {
		c.ID = "a"
		c.Revision = 1
		c.Selector = "device"
		c.SelectorID = "device-a"
		c.Authoring = "native-declaration"
		c.Desired = "present"
		c.Value = json.RawMessage(`{}`)
		if got := Evaluate([]Entry{{Key: "opaque/x", Candidates: []Candidate{c}}}, Target{}); got.Status != "rejected-reserved-identity" {
			t.Fatalf("accepted reserved: %+v", got)
		}
	}
	profile := Candidate{ID: "layer-impersonation", Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`), Identifier: "com.brewmdm.layer.pppc"}
	if got := Evaluate([]Entry{{Key: "opaque/profile/com.brewmdm.layer.pppc", Candidates: []Candidate{profile}}}, Target{ProfileRoute: "imperative"}); got.Status != "rejected-reserved-identity" {
		t.Fatalf("accepted reserved layer profile: %+v", got)
	}
}

func TestPatcherIdentifiersAreReservedForLayerProfiles(t *testing.T) {
	const identifier = "com.brewmdm.third-party-patcher.preferences"
	const key = "opaque/profile/" + identifier
	present := Candidate{ID: "a", Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`), Identifier: identifier}
	absent := Candidate{ID: "a", Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "absent"}
	for name, entry := range map[string]Entry{
		"present":                   {Key: key, Candidates: []Candidate{present}},
		"absent":                    {Key: key, Candidates: []Candidate{absent}},
		"present under another key": {Key: "pppc/example", Candidates: []Candidate{present}},
	} {
		if got := Evaluate([]Entry{entry}, Target{ProfileRoute: "imperative"}); got.Status != "rejected-reserved-identity" {
			t.Errorf("%s %s = %s", identifier, name, got.Status)
		}
	}
	setting := Setting{Kind: "opaque", Name: identifier, AuthoringKind: "profile", OpaquePayload: []byte(`true`)}
	if _, err := CanonicalKey(setting); err == nil {
		t.Errorf("%s has a profile key", identifier)
	}
	setting.AuthoringKind = "native-declaration"
	if declaration, err := CanonicalKey(setting); err != nil || reservedCanonicalKey(declaration) {
		t.Errorf("%s as a declaration = %q %v", identifier, declaration, err)
	}
	if ThirdPartyPatcherIdentifier("com.brewmdm.service-certificate") || ThirdPartyPatcherIdentifier("com.example.third-party-patcher.preferences") {
		t.Error("another identifier is reserved")
	}
}

func TestEvaluationPreservesExistingServiceCertificateAbsenceClaims(t *testing.T) {
	const key = "opaque/profile/com.brewmdm.service-cert.lab-network"
	absent := Candidate{ID: "a", Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "absent"}
	got := Evaluate([]Entry{{Key: key, Candidates: []Candidate{absent}}}, Target{ProfileRoute: "imperative"})
	if got.Status != "selected" || len(got.Entries) != 1 || got.Entries[0].Key != key || got.Entries[0].Desired != "absent" {
		t.Fatalf("historical absence claim not selected: %+v", got)
	}
}

func TestEnrolmentIdentityReservedForLayerClaims(t *testing.T) {
	for _, tc := range []struct {
		name        string
		identifier  string
		payloadType string
	}{
		{"root", "app.brewmdm.enrollment", "com.apple.configuration.privacy"},
		{"scep-child", "app.brewmdm.enrollment.scep", "com.apple.configuration.privacy"},
		{"mdm-child", "app.brewmdm.enrollment.mdm", "com.apple.configuration.privacy"},
		{"other-child", "app.brewmdm.internal", "com.apple.configuration.privacy"},
		{"mdm-type", "com.example.profile", "com.apple.mdm"},
		{"scep-type", "com.example.profile", "com.apple.security.scep"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := Candidate{ID: "group", Revision: 1, Selector: "group", SelectorID: "group", SelectorRevision: ptr64(1), Priority: ptrInt(10), Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`), Identifier: tc.identifier, PayloadTypes: []string{tc.payloadType}}
			if got := Evaluate([]Entry{{Key: "opaque/profile/" + tc.identifier, Candidates: []Candidate{candidate}}}, Target{ProfileRoute: "imperative"}); got.Status != "rejected-reserved-identity" {
				t.Fatalf("reserved claim status = %s", got.Status)
			}
		})
	}
	if _, err := CanonicalKey(Setting{Kind: "opaque", Name: "app.brewmdm.enrollment", AuthoringKind: "profile", OpaquePayload: []byte(`true`)}); err == nil {
		t.Fatal("reserved opaque key accepted")
	}
	registry, err := NewRegistry("brewmdm.mdm-layer-adapters/v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("profile", "opaque", func([]byte) ([]Claim, error) {
		return []Claim{{Key: "opaque/profile/app.brewmdm.enrollment", Desired: "present", Value: json.RawMessage(`true`)}}, nil
	}, "opaque/profile/"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Seal(false); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Claims("profile", "opaque", nil); err == nil {
		t.Fatal("adapter emitted reserved opaque key")
	}
}

func TestRegistrySealRefusesSharedNamespace(t *testing.T) {
	registry, err := NewRegistry("brewmdm.mdm-layer-adapters/v1")
	if err != nil {
		t.Fatal(err)
	}
	profile := func([]byte) ([]Claim, error) {
		return []Claim{{Key: "restrictions/allowCamera", Desired: "present", Value: json.RawMessage(`false`)}}, nil
	}
	if err := registry.Register("profile", "restrictions", profile, "restrictions/"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("native-declaration", "restrictions", profile, "restrictions/"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Seal(false); err == nil {
		t.Fatal("shared namespace sealed for C1")
	}
	if err := registry.Seal(true); err != nil {
		t.Fatalf("C2 namespace allowance: %v", err)
	}
}

func TestRegistrySealRefusesOverlappingNamespaces(t *testing.T) {
	registry, err := NewRegistry("brewmdm.mdm-layer-adapters/v1")
	if err != nil {
		t.Fatal(err)
	}
	adapter := func([]byte) ([]Claim, error) {
		return []Claim{{Key: "restrictions/admin/allowCamera", Desired: "present", Value: json.RawMessage(`true`)}}, nil
	}
	if err := registry.Register("profile", "all-restrictions", adapter, "restrictions/"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("native-declaration", "admin-restrictions", adapter, "restrictions/admin/"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Seal(false); err == nil {
		t.Fatal("overlapping cross-authoring namespaces sealed for C1")
	}
}

func TestAdapterClaimsCarryCanonicalValues(t *testing.T) {
	registry, err := NewRegistry("brewmdm.mdm-layer-adapters/v1")
	if err != nil {
		t.Fatal(err)
	}
	adapter := func(raw []byte) ([]Claim, error) {
		return []Claim{{Key: "restrictions/allowCamera", Desired: "present", Value: json.RawMessage(raw)}}, nil
	}
	if err := registry.Register("profile", "restrictions", adapter, "restrictions/"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Seal(false); err != nil {
		t.Fatal(err)
	}
	left, err := registry.Claims("profile", "restrictions", []byte(`{"a":1,"b":2}`))
	if err != nil {
		t.Fatal(err)
	}
	right, err := registry.Claims("profile", "restrictions", []byte(`{"b":2,"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(left, right) {
		t.Fatalf("semantic canonical values differ: %s / %s", left[0].Value, right[0].Value)
	}
}

func cloneResult(t *testing.T, v Result) Result {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out Result
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
func ptr64(v int64) *int64 { return &v }
func ptrInt(v int) *int    { return &v }

func TestCandidateDigestCanonicalReplay(t *testing.T) {
	a := []Entry{{Key: "opaque/settings", Candidates: []Candidate{{ID: "b", Revision: 2, Selector: "device", Authoring: "profile", Desired: "present", Value: json.RawMessage(`{"z":2,"a":1}`)}, {ID: "a", Revision: 1, Selector: "device", Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`)}}}}
	b := []Entry{{Key: "opaque/settings", Candidates: []Candidate{a[0].Candidates[1], a[0].Candidates[0]}}}
	b[0].Candidates[1].Value = json.RawMessage(`{ "a": 1, "z": 2 }`)
	first, err := CandidateDigest(a, Target{ProfileRoute: "imperative"}, "adapter-v1")
	if err != nil {
		t.Fatal(err)
	}
	replay, err := CandidateDigest(b, Target{ProfileRoute: "imperative"}, "adapter-v1")
	if err != nil || replay != first {
		t.Fatalf("replay digest: %x %x %v", first, replay, err)
	}
	changed, err := CandidateDigest(b, Target{ProfileRoute: "declarative"}, "adapter-v1")
	if err != nil || changed == first {
		t.Fatal("route change did not alter candidate digest")
	}
	if _, err := CandidateDigest(a, Target{}, ""); err == nil {
		t.Fatal("missing adapter version accepted")
	}
}

func TestInvalidSourceAndMissingRouteBlock(t *testing.T) {
	base := Candidate{ID: "assignment", Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`)}
	for _, mutation := range []struct {
		name   string
		change func(*Candidate)
	}{
		{"missing-selector-id", func(c *Candidate) { c.SelectorID = "" }},
		{"missing-revision", func(c *Candidate) { c.Revision = 0 }},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			c := base
			mutation.change(&c)
			got := Evaluate([]Entry{{Key: "restrictions/allowCamera", Candidates: []Candidate{c}}}, Target{ProfileRoute: "imperative"})
			if got.Status != "rejected-ambiguous-mapping" {
				t.Fatalf("accepted incomplete source: %+v", got)
			}
		})
	}
	got := Evaluate([]Entry{{Key: "restrictions/allowCamera", Candidates: []Candidate{base}}}, Target{})
	if got.Status != "rejected-invalid-route" {
		t.Fatalf("accepted missing profile route: %+v", got)
	}
}

func TestAllConflictingKeysAreProjected(t *testing.T) {
	claim := func(id string) Candidate {
		return Candidate{ID: id, Revision: 1, Selector: "device", SelectorID: "device-a", Authoring: "profile", Desired: "present", Value: json.RawMessage(`true`)}
	}
	got := Evaluate([]Entry{
		{Key: "restrictions/allowCamera", Candidates: []Candidate{claim("a"), claim("b")}},
		{Key: "restrictions/allowScreenCapture", Candidates: []Candidate{claim("c"), claim("d")}},
	}, Target{RetainedGeneration: 9})
	if got.Status != "conflict" || got.RetainedGeneration != 9 || len(got.Entries) != 0 || len(got.Conflicts) != 2 {
		t.Fatalf("incomplete conflict projection: %+v", got)
	}
	if got.Conflicts[0].Key != "restrictions/allowCamera" || len(got.Conflicts[0].Claimants) != 2 || got.Conflicts[1].Key != "restrictions/allowScreenCapture" || len(got.Conflicts[1].Claimants) != 2 {
		t.Fatalf("conflicts: %+v", got.Conflicts)
	}
}
