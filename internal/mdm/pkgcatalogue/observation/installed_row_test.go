package observation

import (
	"maps"
	"testing"

	"github.com/micromdm/plist"
)

// Every reader of a complete list must judge a row in the same way.
func TestOneRowCannotVoidAListUnlessItCouldBeAnyApp(t *testing.T) {
	request, err := plist.Marshal(map[string]any{"Command": map[string]any{"RequestType": "InstalledApplicationList"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, refusal string
		row           any
	}{
		{"no identifier, as macOS sends it", "", map[string]any{"Name": "exampled", "BundleSize": 4096, "Installing": false}},
		{"no identifier and no installing state", "", map[string]any{"Name": "exampled"}},
		{"not a dictionary", refusedNotRow, "exampled"},
		{"empty identifier", refusedIdentifier, map[string]any{"Identifier": "", "Name": "exampled"}},
		{"identifier that is not a string", refusedIdentifier, map[string]any{"Identifier": 7, "Name": "exampled"}},
		{"no identifier and no name", refusedNameless, map[string]any{"BundleSize": 4096}},
		{"no identifier and a name that is not a string", refusedNameless, map[string]any{"Name": 7}},
		{"no identifier and still installing", refusedInstalling, map[string]any{"Name": "exampled", "Installing": true}},
		{"no identifier and an installing state that is not a boolean", refusedInstalling, map[string]any{"Name": "exampled", "Installing": "no"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": []any{map[string]any{"Identifier": "com.example.other", "ShortVersion": "1.0"}, test.row}})
			if err != nil {
				t.Fatal(err)
			}
			if refusal, rows := CheckStandingInventory(request, raw); refusal != test.refusal || rows != 2 {
				t.Errorf("receipt = %q with %d rows, want %q with 2", refusal, rows, test.refusal)
			}
			settled := SettledInstalledBundles(raw)
			if complete := test.refusal == ""; (settled != nil) != complete || complete && !maps.Equal(settled, map[string]bool{"com.example.other": true}) {
				t.Errorf("settled bundles = %v, want complete %t", settled, complete)
			}
			want := "absent"
			if test.refusal != "" {
				want = "unknown"
			}
			if state, _ := ObserveApplication(raw, "com.example.tool", "CFBundleShortVersionString", limitsForTest().ObservedVersionBytes); state != want {
				t.Errorf("missing app = %q, want %q", state, want)
			}
		})
	}
}
