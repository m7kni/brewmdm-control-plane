package observation

import (
	"testing"

	"github.com/micromdm/plist"
)

// A placeholder row beside the app does not make the app ambiguous. Two copies
// with a size of their own still do.
func TestPlaceholderRowIsNotASecondCopy(t *testing.T) {
	const bundle = "com.example.tool"
	row := func(build string, size int) map[string]any {
		out := map[string]any{"Identifier": bundle, "Installing": false, "ShortVersion": "3.0.5", "Version": build}
		if size > 0 {
			out["BundleSize"] = size
		}
		return out
	}
	for _, test := range []struct {
		name           string
		rows           []any
		state, version string
	}{
		{"size 1", []any{row("3.0.5", 1), row("115", 3047456)}, "reported", "115"},
		{"no size", []any{row("115", 3047456), row("3.0.5", 0)}, "reported", "115"},
		{"two copies", []any{row("114", 3047000), row("115", 3047456)}, "unknown", ""},
		{"two rows without a size", []any{row("3.0.5", 0), row("115", 0)}, "unknown", ""},
		{"a small row with its own build", []any{row("114", 1), row("115", 3047456)}, "unknown", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": test.rows})
			if err != nil {
				t.Fatal(err)
			}
			state, version := ObserveApplication(raw, bundle, "CFBundleVersion", limitsForTest().ObservedVersionBytes)
			if state != test.state || version != test.version {
				t.Errorf("observed %q %q, want %q %q", state, version, test.state, test.version)
			}
		})
	}
}
