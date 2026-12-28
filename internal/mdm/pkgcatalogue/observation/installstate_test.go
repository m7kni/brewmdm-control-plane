package observation

import (
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

// Only a boolean HasUpdateAvailable places an App Store app's version, and a list
// that may hide the app or is not settled answers nothing.
func TestObserveStoreAppPlacesTheVersionByApplesUpdateKey(t *testing.T) {
	t.Parallel()
	row := func(changes map[string]any) map[string]any {
		out := map[string]any{"Identifier": "com.example.store", "Name": "Store", "ShortVersion": "3.4", "Version": "340", "Installing": false, "BundleSize": 1000}
		for key, value := range changes {
			if value == nil {
				delete(out, key)
			} else {
				out[key] = value
			}
		}
		return out
	}
	limit := limitsForTest().ObservedVersionBytes
	for name, test := range map[string]struct {
		rows           []any
		state, version string
	}{
		"not listed":               {[]any{row(map[string]any{"Identifier": "com.example.Store"})}, StateNotInstalled, ""},
		"an empty list":            {[]any{}, StateNotInstalled, ""},
		"update available":         {[]any{row(map[string]any{"HasUpdateAvailable": true})}, StateUpdateAvailable, "3.4"},
		"no update":                {[]any{row(map[string]any{"HasUpdateAvailable": false})}, StateUpToDate, "3.4"},
		"no update key":            {[]any{row(nil)}, StateInstalled, "3.4"},
		"an update key of text":    {[]any{row(map[string]any{"HasUpdateAvailable": "false"})}, StateInstalled, "3.4"},
		"no version":               {[]any{row(map[string]any{"HasUpdateAvailable": false, "ShortVersion": nil})}, StateUpToDate, ""},
		"a version past the bound": {[]any{row(map[string]any{"ShortVersion": strings.Repeat("1", limit+1)})}, StateInstalled, ""},
		"a version at the bound":   {[]any{row(map[string]any{"ShortVersion": strings.Repeat("1", limit)})}, StateInstalled, strings.Repeat("1", limit)},
		"still installing":         {[]any{row(map[string]any{"Installing": true, "HasUpdateAvailable": false})}, StateUnknown, ""},
		"copies that agree":        {[]any{row(map[string]any{"HasUpdateAvailable": false}), row(map[string]any{"HasUpdateAvailable": false})}, StateUpToDate, "3.4"},
		"copies that differ": {[]any{row(map[string]any{"HasUpdateAvailable": false}), row(map[string]any{"HasUpdateAvailable": true, "ShortVersion": "3.3"})},
			StateInstalled, ""},
		"a nameless row beside no app":  {[]any{map[string]any{"ShortVersion": "1"}}, StateUnknown, ""},
		"a nameless row beside the app": {[]any{map[string]any{"ShortVersion": "1"}, row(map[string]any{"HasUpdateAvailable": true})}, StateUpdateAvailable, "3.4"},
		"a row that is no app":          {[]any{"text", row(nil)}, StateUnknown, ""},
	} {
		raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": test.rows})
		if err != nil {
			t.Fatal(err)
		}
		if state, version := ReadInstalledList(raw).ObserveStoreApp("com.example.store", limit); state != test.state || version != test.version {
			t.Errorf("%s = %q %q, want %q %q", name, state, version, test.state, test.version)
		}
	}
	for name, list := range map[string]InstalledList{"no answer": {}, "an unreadable answer": ReadInstalledList([]byte("not a plist"))} {
		if state, version := list.ObserveStoreApp("com.example.store", limit); state != StateUnknown || version != "" {
			t.Errorf("%s = %q %q, want unknown", name, state, version)
		}
	}
}

func TestDisplayVersionLeavesOutABuildThatWasNotReported(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]string{"2.1": "2.1", "2.1" + buildUnseen: "", "": ""} {
		if got := DisplayVersion(version); got != want {
			t.Errorf("DisplayVersion(%q) = %q, want %q", version, got, want)
		}
	}
}
