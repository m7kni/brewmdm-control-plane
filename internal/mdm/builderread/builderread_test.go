package builderread

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestDiffPayloadsReportsKeyPathsAndKindsNeverValues(t *testing.T) {
	from := []byte(`{"MinimumLength":12,"CustomRegex":{"Regex":"^a$","Description":{"en":"uno-text"}},"Gone":true,"List":[1,2],"Same":{"b":1,"a":2}}`)
	to := []byte(`{"MinimumLength":14,"CustomRegex":{"Regex":"^a$","Description":{"en":"two","fr":"deux"}},"List":[2,1],"Same":{"a":2,"b":1},"New":"secret-value"}`)
	changes, truncated, err := DiffPayloads(from, to)
	if err != nil || truncated {
		t.Fatal(err, truncated)
	}
	got := []string{}
	for _, change := range changes {
		got = append(got, change.Path+" "+change.Change)
	}
	want := []string{"CustomRegex.Description.en changed", "CustomRegex.Description.fr added", "Gone removed", "List changed", "MinimumLength changed", "New added"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changes = %v, want %v", got, want)
	}
	encoded, _ := json.Marshal(changes)
	for _, value := range []string{"secret-value", "deux", "14", "uno-text"} {
		if strings.Contains(string(encoded), value) {
			t.Fatalf("diff carried value %q: %s", value, encoded)
		}
	}
	if changes[0].FromKind == nil || *changes[0].FromKind != "string" || changes[2].ToKind != nil || *changes[2].FromKind != "boolean" {
		t.Fatalf("kinds = %+v", changes)
	}
	// Dotted wire keys stay unambiguous through Keys.
	changes, _, _ = DiffPayloads([]byte(`{"a.b":1}`), []byte(`{"a":{"b":1}}`))
	if len(changes) != 2 || !reflect.DeepEqual(changes[0].Keys, []string{"a"}) || !reflect.DeepEqual(changes[1].Keys, []string{"a.b"}) {
		t.Fatalf("dotted = %+v", changes)
	}
	if _, _, err := DiffPayloads([]byte(`[]`), []byte(`{}`)); err == nil {
		t.Fatal("non-object payload accepted")
	}
	if changes, _, _ := DiffPayloads([]byte(`{"n":1.0}`), []byte(`{"n":1.0}`)); len(changes) != 0 {
		t.Fatalf("identical payloads differ: %+v", changes)
	}
}

func TestDiffPayloadsTruncatesAtTheBound(t *testing.T) {
	var builder strings.Builder
	builder.WriteString("{")
	for index := 0; index < MaximumChanges+10; index++ {
		if index > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`"k` + strings.Repeat("x", index%7) + string(rune('a'+index%26)) + `_` + itoa(index) + `":1`)
	}
	builder.WriteString("}")
	changes, truncated, err := DiffPayloads([]byte(`{}`), []byte(builder.String()))
	if err != nil || !truncated || len(changes) != MaximumChanges {
		t.Fatalf("len=%d truncated=%v err=%v", len(changes), truncated, err)
	}
	// Truncation keeps the same stable prefix on every call.
	for attempt := 0; attempt < 5; attempt++ {
		again, _, _ := DiffPayloads([]byte(`{}`), []byte(builder.String()))
		if !reflect.DeepEqual(again, changes) {
			t.Fatal("truncated diff is not deterministic")
		}
	}
}

func itoa(value int) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func TestReferencesComeFromTheGeneratedCatalogue(t *testing.T) {
	if got := ActivationConfigurations([]byte(`{"StandardConfigurations":["b","a","b",7,""]}`)); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("activation = %v", got)
	}
	if got := ActivationConfigurations([]byte(`{"StandardConfigurations":"a"}`)); len(got) != 0 {
		t.Fatalf("malformed activation = %v", got)
	}
	got, err := AssetReferences("com.apple.configuration.account.mail", []byte(`{"IncomingServer":{"AuthenticationCredentialsAssetReference":"cred"},"SMIME":{"Signing":{"IdentityAssetReference":"id"}},"UserIdentityAssetReference":"user","NotAReference":"nope"}`))
	if err != nil || !reflect.DeepEqual(got, []string{"cred", "id", "user"}) {
		t.Fatalf("mail = %v %v", got, err)
	}
	// An array of references is an arrayItem field in the catalogue.
	got, err = AssetReferences("com.apple.configuration.watch.enrollment", []byte(`{"AnchorCertificateAssetReferences":["one","two"]}`))
	if err != nil || !reflect.DeepEqual(got, []string{"one", "two"}) {
		t.Fatalf("watch = %v %v", got, err)
	}
	// A type with no reference fields references nothing, whatever its keys.
	got, err = AssetReferences("com.apple.configuration.passcode.settings", []byte(`{"CredentialAssetReference":"x"}`))
	if err != nil || len(got) != 0 {
		t.Fatalf("passcode = %v %v", got, err)
	}
}

func TestWorstRollUp(t *testing.T) {
	for name, tc := range map[string]struct {
		targets  LibraryTargets
		ever     int64
		layer    LayerAssignments
		standing bool
		decl     string
		profile  string
	}{
		"none":                            {decl: StatusInfo, profile: StatusInfo},
		"ok":                              {targets: LibraryTargets{Total: 2, OK: 2}, decl: StatusOK, profile: StatusOK},
		"warn":                            {targets: LibraryTargets{Total: 2, OK: 1, Warn: 1}, decl: StatusWarn, profile: StatusWarn},
		"fail":                            {targets: LibraryTargets{Total: 2, Warn: 1, Fail: 1}, decl: StatusFail, profile: StatusFail},
		"withdrawing":                     {targets: LibraryTargets{Withdrawing: 1}, ever: 1, decl: StatusInfo, profile: StatusWarn},
		"retired":                         {ever: 3, decl: StatusInfo, profile: StatusRetired},
		"layer only":                      {ever: 3, layer: LayerAssignments{Groups: 1}, decl: StatusInfo, profile: StatusInfo},
		"standing with no current device": {ever: 3, standing: true, decl: StatusInfo, profile: StatusInfo},
	} {
		if got := DeclarationWorst(tc.targets); got != tc.decl {
			t.Errorf("%s declaration = %s", name, got)
		}
		if got := ProfileWorst(tc.targets, tc.ever, tc.layer, tc.standing); got != tc.profile {
			t.Errorf("%s profile = %s", name, got)
		}
	}
	items := []LibraryItem{{Identifier: "b", Worst: StatusOK}, {Identifier: "a", Worst: StatusRetired}, {Identifier: "c", Worst: StatusFail}, {Identifier: "a", Worst: StatusFail}}
	SortLibrary(items)
	if items[0].Identifier != "a" || items[1].Identifier != "c" || items[2].Worst != StatusOK || items[3].Worst != StatusRetired {
		t.Fatalf("sorted = %+v", items)
	}
}

func TestDanglingIdentifierShape(t *testing.T) {
	for value, want := range map[string]bool{
		"com.example.missing": true, "a.b": true, "com.example.app-1_x": true,
		"barewordsecret": false, "": false, ".com.example": false, "com.example.": false, "com..example": false,
		"not an identifier: hunter2": false, "com.example/evil": false, strings.Repeat("a.", 127) + "ab": false, strings.Repeat("a.", 126) + "abc": true,
	} {
		if got := danglingIdentifier(value); got != want {
			t.Errorf("danglingIdentifier(%q) = %v, want %v", value, got, want)
		}
	}
}
