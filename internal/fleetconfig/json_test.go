package fleetconfig

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStrictLexicalAndClosedResourceBoundary(t *testing.T) {
	bad := []string{
		`{"apiVersion":"config.brewmdm.io/v2","kind":"Brewfile","key":"base","Key":"other","desiredState":"absent"}`,
		`{"apiVersion":"config.brewmdm.io/v2","Kind":"Brewfile","key":"base","desiredState":"absent"}`,
		`{"apiVersion":"config.brewmdm.io/v2","kind":"Brewfile","key":"base","desiredState":"absent","spec":null}`,
		`{"apiVersion":"config.brewmdm.io/v2","kind":"Brewfile","key":null,"desiredState":"absent"}`,
		`{"apiVersion":"config.brewmdm.io/v2","kind":"Brewfile","key":"\ud800","desiredState":"absent"}`,
		`{"apiVersion":"config.brewmdm.io/v2","kind":"Brewfile","key":"base","desiredState":"absent"} {}`,
	}
	for _, raw := range bad {
		if _, e := resourceFromBytes([]byte(raw)); e == nil {
			t.Fatalf("accepted closed-envelope violation: %q", raw)
		}
	}
	for _, raw := range []string{`1.0`, `1e2`, `"\udc00"`, `"\ud800x"`, string([]byte{0xef, 0xbb, 0xbf}) + `{}`, `"safe\u202eunsafe"`, `"\u034f"`, strings.Repeat("[", 32) + `0` + strings.Repeat("]", 32)} {
		if _, e := parseJSON([]byte(raw)); e == nil {
			t.Fatalf("accepted invalid lexical input: %q", raw)
		}
	}
	if _, e := parseJSON([]byte(`"\ud83d\ude00"`)); e != nil {
		t.Fatal("valid surrogate pair", e)
	}
}
func TestNullAndNestedUnknownMembersRefused(t *testing.T) {
	specs := []struct{ kind, spec string }{
		{"Brewfile", `{"name":"Base","entries":[{"kind":"brew","value":"git"}],"authoritative":null}`},
		{"Brewfile", `{"name":null,"entries":[{"kind":"brew","value":"git"}],"authoritative":false}`},
		{"Brewfile", `{"name":"Base","entries":[null],"authoritative":false}`},
		{"Brewfile", `{"name":"Base","entries":[{"kind":"brew","value":null}],"authoritative":false}`},
		{"Brewfile", `{"name":"Base","entries":[{"kind":"brew","value":"git","args":["private"]}],"authoritative":false}`},
		{"Brewfile", `{"name":"Base","entries":[{"kind":"brew","value":"git"}],"authoritative":false,"target":{"kind":"StaticGroup","key":"base","revision":1,"priority":null}}`},
		{"Brewfile", `{"name":"Base","entries":[{"kind":"brew","value":"git"}],"authoritative":false,"target":{"kind":"StaticGroup","key":"base","revision":1e2,"priority":0}}`},
		{"StaticGroup", `{"name":"Base","description":null,"members":[]}`},
		{"StaticGroup", `{"name":"Base","members":[null]}`},
		{"StaticGroup", `{"name":"Base","members":null}`},
		{"DynamicGroup", `{"name":"Base","rule":{"predicate":{"fact":"platform","op":"equals","value":"macos","future":true}}}`},
		{"DynamicGroup", `{"name":"Base","rule":{"all":null}}`},
		{"DynamicGroup", `{"name":"Base","rule":{"predicate":{"fact":"platform","op":"equals","value":"macos","package":""}}}`},
	}
	for _, v := range specs {
		r := Resource{APIVersion: APIVersion, Kind: v.kind, Key: "base", DesiredState: "present", Spec: json.RawMessage(v.spec)}
		_, _, e := CanonicalizeResource(r, Limits{MaximumTargets: 100})
		requireCode(t, e, "invalid-request")
		if strings.Contains(e.Error(), "private") {
			t.Fatal("error echoed rejected value")
		}
	}
}
func TestCanonicalStringsDoNotConfuseLiteralEscapes(t *testing.T) {
	type item struct {
		Value string `json:"value"`
	}
	for _, tc := range []struct{ in, want string }{{`\u2028`, `{"value":"\\u2028"}`}, {`\u2029`, `{"value":"\\u2029"}`}, {"\u2028", "{\"value\":\"\u2028\"}"}, {"Cafe\u0301", `{"value":"Café"}`}, {"<>&", `{"value":"<>&"}`}} {
		raw, e := CanonicalJSON(item{tc.in})
		if e != nil || string(raw) != tc.want {
			t.Fatalf("%q => %q want %q (%v)", tc.in, raw, tc.want, e)
		}
		var got item
		if json.Unmarshal(raw, &got) != nil {
			t.Fatal("invalid JSON")
		}
	}
	if _, e := CanonicalJSON(map[string]string{"x": "y"}); e == nil {
		t.Fatal("map accepted")
	}
	if _, e := CanonicalJSON(json.RawMessage(`{"x":1,"X":2}`)); e == nil {
		t.Fatal("raw duplicate bypass")
	}
}
func TestNFCAndEquivalentBrewfileCanonicalizeToKnownAnswer(t *testing.T) {
	raw := `{ "spec": { "authoritative": false, "entries": [ { "value": "git", "kind": "brew" }, { "kind": "brew", "value": "homebrew/core/git" } ], "name": "Base" }, "desiredState": "present", "key": "base", "kind": "Brewfile", "apiVersion": "config.brewmdm.io/v2" }`
	r, e := resourceFromBytes([]byte(raw))
	if e != nil {
		t.Fatal(e)
	}
	_, canonical, e := CanonicalizeResource(r, Limits{MaximumTargets: 100})
	if e != nil || string(canonical) != katResource {
		t.Fatalf("%s %v", canonical, e)
	}
	for _, v := range []struct{ name, key, want string }{{"東京", "unicode", "resource--unicode.json"}, {"Cafe\u0301", "nfc", "caf--nfc.json"}, {"Café", "nfc", "caf--nfc.json"}} {
		path, e := DerivePath("Brewfile", v.name, v.key)
		if e != nil || path != "resources/brewfiles/"+v.want {
			t.Fatal(path, e)
		}
	}
}
func TestCodecExactBytesFilesAndScope(t *testing.T) {
	for _, scope := range []Scope{{Mode: "complete", Kinds: []string{"Brewfile"}}, {Mode: "partial"}, {Mode: "partial", Kinds: []string{"Brewfile"}, Keys: []string{}}, {Mode: "partial", Keys: []string{"a", "a"}}} {
		if _, e := ValidateScope(scope); e == nil {
			t.Fatalf("accepted %+v", scope)
		}
	}
	b := bundleFor(t, Scope{Mode: "complete"}, present("base"))
	in := Input{Root: File{Path: "fleet.json", Content: b.Root}, Files: b.Files}
	c := Codec{Limits: Limits{MaximumTargets: 100}}
	in.Files[0].Content = append(in.Files[0].Content, ' ')
	_, e := c.DecodeAndCanonicalize(in)
	requireCode(t, e, "invalid-request")
	in.Files[0].Content = b.Documents[0].Canonical
	in.Files[0].Symlink = true
	_, e = c.DecodeAndCanonicalize(in)
	requireCode(t, e, "invalid-request")
	_, e = (Codec{}).DecodeAndCanonicalize(in)
	requireCode(t, e, "unavailable")
	for _, path := range []string{"resources/brewfiles/../base.json", "resources/brewfiles/%2e.json", "resources/brewfiles/a/b.json", "resources/brewfiles/a\\b.json", "resources/brewfiles/東京.json"} {
		if validPath(path, "Brewfile") {
			t.Fatal(path)
		}
	}
}
