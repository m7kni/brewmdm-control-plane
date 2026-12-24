package schema

import (
	"strings"
	"testing"
)

// A wire-only call must not silently select the first Apple schema variant.
func TestSharedPayloadRefusesFirstMatch(t *testing.T) {
	for _, tc := range []struct{ name, path, os, version string }{
		{"com.apple.MCX", "", "macOS", "10.8"},
		{"com.apple.extensiblesso", "TeamIdentifier", "iOS", "18"},
	} {
		target := Target{OS: tc.os, OSVersion: tc.version, Channel: "device", Enrollment: "device", Scope: "system"}
		if err := ValidateKey(FamilyProfile, tc.name, tc.path, target); err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Errorf("%s %s: want ambiguity, got %v", tc.name, tc.path, err)
		}
	}
}

// These expectations are the pinned Apple per-variant channel/floor facts,
// not an OR of the rows for a wire type. Selecting the first row fails this table.
func TestCanonicalVariantGolden(t *testing.T) {
	for _, tc := range []struct {
		schema, name, path, os, version, channel string
		refusal                                  string
	}{
		{"com.apple.MCX(Accounts)", "com.apple.MCX", "", "macOS", "10.8", "user", "unavailable on the user channel"},
		{"com.apple.MCX(Mobility)", "com.apple.MCX", "", "macOS", "10.8", "user", ""},
		{"com.apple.MCX(TimeServer)", "com.apple.MCX", "", "macOS", "10.8", "device", "requires macOS 10.12.4 or later"},
		{"com.apple.MCX(TimeServer)", "com.apple.MCX", "", "macOS", "10.12.4", "device", ""},
		{"com.apple.MCX(WiFi)", "com.apple.MCX", "", "macOS", "10.8", "device", "requires macOS 10.9 or later"},
		{"com.apple.MCX(WiFi)", "com.apple.MCX", "", "macOS", "10.9", "device", ""},
		{"com.apple.extensiblesso", "com.apple.extensiblesso", "TeamIdentifier", "iOS", "18", "device", "unavailable on iOS"},
		{"com.apple.extensiblesso(kerberos)", "com.apple.extensiblesso", "TeamIdentifier", "iOS", "18", "device", ""},
		{"com.apple.extensiblesso", "com.apple.extensiblesso", "TeamIdentifier", "macOS", "15", "device", ""},
	} {
		t.Run(tc.schema+"/"+tc.os+"/"+tc.version+"/"+tc.channel, func(t *testing.T) {
			target := Target{OS: tc.os, OSVersion: tc.version, Channel: tc.channel, Enrollment: "device", Scope: "system"}
			err := ValidateKey(FamilyProfile, tc.name, tc.path, target, tc.schema)
			if tc.refusal == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Fatalf("want refusal %q, got %v", tc.refusal, err)
			}
		})
	}
}

func TestCanonicalSelectorRefusesMismatch(t *testing.T) {
	target := Target{OS: "macOS", OSVersion: "15", Channel: "device", Enrollment: "device", Scope: "system"}
	for _, selectors := range [][]string{{""}, {"unknown"}, {"com.apple.MCX(Mobility)", "com.apple.MCX(WiFi)"}, {"com.apple.extensiblesso"}} {
		if err := ValidateKey(FamilyProfile, "com.apple.MCX", "", target, selectors...); err == nil {
			t.Fatalf("accepted selectors %q", selectors)
		}
	}
	if err := ValidateKey(FamilyCommand, "com.apple.MCX", "", target, "com.apple.MCX(Mobility)"); err == nil {
		t.Fatal("accepted wrong family")
	}
	if err := ValidateKey(FamilyProfile, "com.apple.MCX", "not-a-key", target, "com.apple.MCX(Mobility)"); err == nil {
		t.Fatal("accepted unknown key")
	}
	// Agreeing variants preserve wire-only success and strict unsupported refusal.
	if err := ValidateKey(FamilyProfile, "com.apple.MCX", "", target); err != nil {
		t.Fatal(err)
	}
	target.OS = "iOS"
	if err := ValidateKey(FamilyProfile, "com.apple.MCX", "", target); err == nil {
		t.Fatal("accepted unsupported OS")
	}
}
