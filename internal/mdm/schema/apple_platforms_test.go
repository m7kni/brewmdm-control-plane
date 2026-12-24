package schema

import (
	"errors"
	"testing"
)

func TestValidateTargetAcceptsOnlyCompleteApplePlatformPairs(t *testing.T) {
	base := Target{OSVersion: "27.0", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	with := func(operatingSystem, platform, family string) Target {
		target := base
		target.OS, target.Platform, target.ModelFamily = operatingSystem, platform, family
		return target
	}
	for _, target := range []Target{with("tvOS", "tvos", "Apple TV"), with("watchOS", "watchos", "Apple Watch"), with("visionOS", "visionos", "Apple Vision")} {
		if err := ValidateTarget(target); err != nil {
			t.Errorf("%+v: %v", target, err)
		}
		target.SharedIPad = true
		if err := ValidateTarget(target); err == nil {
			t.Errorf("%s is a Shared iPad", target.OS)
		}
	}
	for _, target := range []Target{
		with("iOS", "tvos", "Apple TV"), with("tvOS", "ios", "Apple TV"), with("tvOS", "tvos", "iPhone"), with("tvOS", "tvos", ""),
		with("watchOS", "watchos", "Watch"), with("watchOS", "", "Apple Watch"), with("visionOS", "visionos", "iPad"), with("iOS", "visionos", "Apple Vision"),
	} {
		if err := ValidateTarget(target); err == nil {
			t.Errorf("contradictory target %+v accepted", target)
		}
	}
}

// The generated table decides each platform's release floor, enrolment type and
// availability. Software update enforcement starts at tvOS 18.4 and visionOS
// 26.0 and does not exist on watchOS.
func TestApplePlatformAvailabilityComesFromTheGeneratedTable(t *testing.T) {
	const enforcement = "com.apple.configuration.softwareupdate.enforcement.specific"
	target := func(operatingSystem, platform, family, version, enrollment string) Target {
		return Target{OS: operatingSystem, OSVersion: version, Channel: "device", Enrollment: enrollment, Scope: "system", Platform: platform, ModelFamily: family, SupervisionKnown: true, Supervised: enrollment == "supervised"}
	}
	for _, tc := range []struct {
		name                  string
		target                Target
		accepted, unavailable bool
	}{
		{"tvOS 18.4", target("tvOS", "tvos", "Apple TV", "18.4", "supervised"), true, false},
		{"tvOS 18.3", target("tvOS", "tvos", "Apple TV", "18.3", "supervised"), false, false},
		{"watchOS 27.0", target("watchOS", "watchos", "Apple Watch", "27.0", "supervised"), false, true},
		{"visionOS 26.0", target("visionOS", "visionos", "Apple Vision", "26.0", "supervised"), true, false},
		{"visionOS 2.4", target("visionOS", "visionos", "Apple Vision", "2.4", "supervised"), false, false},
		{"visionOS User Enrollment", target("visionOS", "visionos", "Apple Vision", "27.0", "user"), false, false},
	} {
		err := Validate(FamilyDeclaration, enforcement, tc.target)
		if (err == nil) != tc.accepted || errors.Is(err, ErrUnavailableOnPlatform) != tc.unavailable {
			t.Errorf("%s = %v, want accepted %t unavailable %t", tc.name, err, tc.accepted, tc.unavailable)
		}
	}
}
