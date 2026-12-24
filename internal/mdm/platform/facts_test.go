package platform

import "testing"

func TestClassifyProductNamesEverySupportedPlatform(t *testing.T) {
	for _, tc := range []struct{ product, model, platform, family string }{
		{"Mac15,3", "", MacOS, FamilyMac},
		{"", "VirtualMac2,1", MacOS, FamilyMac},
		{"iPhone17,1", "MU773LL/A", IOS, FamilyIPhone},
		{"iPad14,1", "", IOS, FamilyIPad},
		{"AppleTV14,1", "MN873LL/A", TVOS, FamilyTV},
		{"Watch7,1", "", WatchOS, FamilyWatch},
		{"RealityDevice14,1", "", VisionOS, FamilyVision},
	} {
		platform, family, identifier, ok := ClassifyProduct(tc.product, tc.model)
		if want := tc.product + tc.model; !ok || platform != tc.platform || family != tc.family || tc.product != "" && identifier != tc.product || tc.product == "" && identifier != want {
			t.Errorf("ClassifyProduct(%q,%q) = %q %q %q %t", tc.product, tc.model, platform, family, identifier, ok)
		}
		if again, canonical, ok := ClassifyModelFamily(family); !ok || again != platform || canonical != family {
			t.Errorf("family %q = %q %q %t, want the same pair", family, again, canonical, ok)
		}
	}
	for _, tc := range []struct{ product, model string }{
		{"", ""}, {"product", ""}, {"AppleTV", ""}, {"appletv14,1", ""}, {"Watch7", ""}, {"RealityDevice14,1 ", ""}, {"AudioAccessory5,1", ""}, {"iPod9,1", ""},
		// The Model fallback is a legacy Mac fact only.
		{"", "AppleTV14,1"}, {"", "Watch7,1"}, {"", "RealityDevice14,1"},
		// Two recognisable identifiers that disagree name no device.
		{"AppleTV14,1", "iPhone17,1"}, {"iPhone17,1", "Watch7,1"}, {"Mac15,3", "RealityDevice14,1"},
	} {
		if platform, family, _, ok := ClassifyProduct(tc.product, tc.model); ok {
			t.Errorf("ClassifyProduct(%q,%q) = %q %q, want refused", tc.product, tc.model, platform, family)
		}
	}
}

// Apple publishes no closed list of device.model.family values: every spelling
// of one family is the same canonical pair, and nothing else is accepted.
func TestClassifyModelFamilyCanonicalisesOnlyKnownSpellings(t *testing.T) {
	for spelling, want := range map[string][2]string{
		"AppleTV": {TVOS, FamilyTV}, "Apple TV": {TVOS, FamilyTV},
		"Watch": {WatchOS, FamilyWatch}, "Apple Watch": {WatchOS, FamilyWatch},
		"RealityDevice": {VisionOS, FamilyVision}, "Vision": {VisionOS, FamilyVision}, "Apple Vision": {VisionOS, FamilyVision}, "Apple Vision Pro": {VisionOS, FamilyVision},
	} {
		if platform, family, ok := ClassifyModelFamily(spelling); !ok || platform != want[0] || family != want[1] {
			t.Errorf("ClassifyModelFamily(%q) = %q %q %t, want %v", spelling, platform, family, ok, want)
		}
	}
	for _, spelling := range []string{"", "mac", "iPod", "appletv", "HomePod", "watchOS", "visionOS"} {
		if _, _, ok := ClassifyModelFamily(spelling); ok {
			t.Errorf("ClassifyModelFamily(%q) accepted", spelling)
		}
	}
}

func TestOperatingSystemIsTheGeneratedSchemaName(t *testing.T) {
	for platform, want := range map[string]string{MacOS: "macOS", IOS: "iOS", TVOS: "tvOS", WatchOS: "watchOS", VisionOS: "visionOS", "": "", "ipados": "", "tvOS": ""} {
		if got := OperatingSystem(platform); got != want {
			t.Errorf("OperatingSystem(%q) = %q, want %q", platform, got, want)
		}
		if Known(platform) != (want != "") || Mobile(platform) != (want != "" && want != "macOS") {
			t.Errorf("%q known=%t mobile=%t", platform, Known(platform), Mobile(platform))
		}
	}
	for value, want := range map[string]bool{"macOS": true, "iOS": true, "iPadOS": true, "tvOS": true, "watchOS": true, "visionOS": true, "": false, "audioOS": false, "tvos": false} {
		if ReportedOperatingSystem(value) != want {
			t.Errorf("ReportedOperatingSystem(%q) = %t", value, !want)
		}
	}
}
