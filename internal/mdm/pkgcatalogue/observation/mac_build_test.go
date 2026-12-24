package observation

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/micromdm/plist"
)

func TestObserveApplicationReadsAMacBuildFromTheReleasePin(t *testing.T) {
	pin := aaprelease.Pinned()
	for _, test := range []struct {
		name, bundle, short, version, field, want string
	}{
		{"the pinned release", pin.BundleIdentifier, pin.Version, pin.Version, "CFBundleVersion", pin.Build},
		{"its short version is unchanged", pin.BundleIdentifier, pin.Version, pin.Version, "CFBundleShortVersionString", pin.Version},
		{"a different version", pin.BundleIdentifier, "4.0.0", "4.0.0", "CFBundleVersion", "4.0.0"},
		{"a real build", pin.BundleIdentifier, pin.Version, "150", "CFBundleVersion", "150"},
		{"another app", "com.example.tool", pin.Version, pin.Version, "CFBundleVersion", pin.Version},
	} {
		raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": []any{map[string]any{
			"Identifier": test.bundle, "ShortVersion": test.short, "Version": test.version, "BundleSize": 1, "Installing": false}}})
		if err != nil {
			t.Fatal(err)
		}
		state, got := ObserveApplication(raw, test.bundle, test.field, limitsForTest().ObservedVersionBytes)
		if state != "reported" || got != test.want {
			t.Errorf("%s = %s %q; want reported %q", test.name, state, got, test.want)
		}
	}
}
