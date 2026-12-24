package enrol

import "testing"

func TestADEProfilePlatformFollowsTheAssignedProfile(t *testing.T) {
	for platform, want := range map[string]Platform{"macos": PlatformMacOS, "ios": PlatformIOS, "ipados": PlatformIOS} {
		got, ok := adeProfilePlatform(platform)
		if !ok || got != want {
			t.Fatalf("adeProfilePlatform(%q) = %q, %v; want %q", platform, got, ok, want)
		}
		v := Variant{Mode: ModeADE, Platform: got}
		if !v.valid() {
			t.Fatalf("ADE variant for %q is not valid", platform)
		}
	}
	for _, platform := range []string{"", "tvos", "macOS", "iOS"} {
		if _, ok := adeProfilePlatform(platform); ok {
			t.Fatalf("adeProfilePlatform(%q) accepted", platform)
		}
	}
}
