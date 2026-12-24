package inventory

import (
	"testing"

	"github.com/micromdm/plist"
)

// During and after a package install, a Mac can list a placeholder row beside
// the app under the same identifier: named or versioned from the installer,
// with no size or a size of 1.
func TestApplicationInstalledBesideAPlaceholderRow(t *testing.T) {
	const bundle = "com.example.tool"
	placeholder := func(installing bool, extra map[string]any) map[string]any {
		row := map[string]any{"Identifier": bundle, "Installing": installing, "ShortVersion": "3.0.5", "Version": "3.0.5"}
		for key, value := range extra {
			row[key] = value
		}
		return row
	}
	app := func(short, build string) map[string]any {
		return map[string]any{"Identifier": bundle, "Name": "Tool", "Installing": false, "BundleSize": 3047456, "ShortVersion": short, "Version": build}
	}
	for _, test := range []struct {
		name string
		rows []any
		want bool
	}{
		{"still installing", []any{placeholder(true, map[string]any{"Name": bundle}), app("3.0.5", "115")}, false},
		{"installed, placeholder left", []any{placeholder(false, map[string]any{"BundleSize": 1}), app("3.0.5", "115")}, true},
		{"placeholder names the new version, the app is the old one", []any{placeholder(false, map[string]any{"BundleSize": 1}), app("3.0.4", "114")}, false},
		{"an installing state that is not a boolean", []any{map[string]any{"Identifier": bundle, "Installing": "no"}, app("3.0.5", "115")}, false},
		{"another app installing", []any{map[string]any{"Identifier": "com.example.other", "Installing": true}, app("3.0.5", "115")}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": test.rows})
			if err != nil {
				t.Fatal(err)
			}
			if got := ApplicationInstalled(raw, bundle, "3.0.5"); got != test.want {
				t.Errorf("installed = %t, want %t", got, test.want)
			}
		})
	}
}
