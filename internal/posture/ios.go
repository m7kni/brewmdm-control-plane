package posture

import (
	"time"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// iOS fact names. The same typed-fact vocabulary as macOS: a fact is a device
// state independent of the source that reports it.
const (
	FactPasscodePresent   = "passcode-present"
	FactPasscodeCompliant = "passcode-compliant"
	FactOSCurrent         = "os-version-current"
)

// The declarative status items (iOS 16 and later, booleans) that carry the
// passcode facts, from the pinned Apple status schema.
const (
	ddmPasscodePresent   = "passcode.is-present"
	ddmPasscodeCompliant = "passcode.is-compliant"
)

// The stored SecurityInfo inventory rows that carry the same passcode facts.
// PasscodeCompliant is the device's own check against every passcode
// requirement on it, accounts included: the closest SecurityInfo claim to
// passcode.is-compliant (PasscodeCompliantWithProfiles covers profiles only
// and is not offered on User Enrollment). Apple offers
// PasscodePresent on every enrolment except User Enrollment, where the
// inventory projection does not keep it.
const (
	securityInfoPasscodePresent   = "SecurityInfo/SecurityInfo/PasscodePresent"
	securityInfoPasscodeCompliant = "SecurityInfo/SecurityInfo/PasscodeCompliant"
)

// IOSPolicy is the built-in compliance policy for iPhone and iPad (platform
// ios). Every iOS device is held to it, and an Owner exception covers a device
// that must deviate. The rules invent no threshold.
//
//   - passcode-required (passcodeRequired): a passcode is set, from the
//     declarative passcode.is-present status item.
//   - passcode-compliance (passcodeRequiredType): the passcode meets the
//     passcode requirements delivered to the device, from passcode.is-compliant.
//     The required passcode type is a configuration value this evaluator does
//     not hold, so what the device reports about its own passcode policy is
//     what is shown, and the verdict is never a claim about the type itself.
//   - jailbreak block (securityBlockJailbrokenDevices): not a rule. BrewMDM
//     neither requests nor stores a Managed Device
//     Attestation, so there is no fact to judge and no jailbreak or
//     attestation verdict is offered, not even an unknown one.
//   - os-current: the device runs no older than the latest
//     catalogue release for its hardware less the Owner-set iOS update delay
//     (see OSCurrencyObservation). The OS version comes from the bound OS
//     observation; the reference comes from the current recorded catalogue
//     (an accepted snapshot no older than the limits file's age bound, whose
//     unexpired releases only count) and the update delay. When either
//     reference input is missing the rule is unknown with reason
//     reference-missing, and when the OS version is missing it is unknown with
//     reason fact-missing: no threshold is ever invented, and no delay is
//     assumed while the Owner has set none. Its gate is the Authenticate
//     check-in's OSVersion, which Apple's schema
//     offers for every enrolment type, User Enrollment included.
//
// Each passcode fact has two sources (see IOSObservations): the declarative
// status item, which the device sends when the value changes, and the
// SecurityInfo query reply. The rules do not change with the source.
//
// Device threat levels come from an endpoint-security agent, so they are not
// rules here.
var IOSPolicy = Policy{
	ID:       "ios",
	Platform: "ios",
	Version:  2,
	Rules: []Rule{
		{ID: "passcode-required", Fact: FactPasscodePresent, Expect: ExpectTrue, Collected: true, Gate: &Gate{Family: mdmschema.FamilyStatusItem, Name: ddmPasscodePresent}},
		{ID: "passcode-compliance", Fact: FactPasscodeCompliant, Expect: ExpectTrue, Collected: true, Gate: &Gate{Family: mdmschema.FamilyStatusItem, Name: ddmPasscodeCompliant}},
		{ID: "os-current", Fact: FactOSCurrent, Expect: ExpectTrue, Collected: true, Gate: &Gate{Family: mdmschema.FamilyCheckIn, Name: "Authenticate", Path: "OSVersion"}},
	},
}

// IOSObservations maps the projected declarative status document and the
// stored SecurityInfo inventory rows into observations. An item or row present
// but unreadable is an invalid observation, never a value; an unreported one is
// no observation at all.
//
// The status item is the primary source for each passcode fact. SecurityInfo
// fills a gap when status is missing or stale. Against fresh status, a newer
// failing or unreadable reply can rule out a pass, but a passing reply cannot
// override a fresh failure or unreadable status.
func IOSObservations(ddm statusfacts.DeviceFacts, inventory []InventoryFact, now time.Time, limits Limits) []Observation {
	observations := iosStatusObservations(ddm)
	freshStatus := map[string]Observation{}
	for _, observation := range observations {
		previous, known := freshStatus[observation.Fact]
		if age(observation.ObservedAt, now) <= limits.FactMaxAge && (!known || observation.ObservedAt.After(previous.ObservedAt)) {
			freshStatus[observation.Fact] = observation
		}
	}
	for _, row := range inventory {
		var fact string
		switch row.Path {
		case securityInfoPasscodePresent:
			fact = FactPasscodePresent
		case securityInfoPasscodeCompliant:
			fact = FactPasscodeCompliant
		default:
			continue
		}
		status, fresh := freshStatus[fact]
		reply := booleanObservation(fact, SourceSecurityInfo, row.ObservedAt, row.Value)
		if !fresh || (status.Valid && status.Value && reply.ObservedAt.After(status.ObservedAt) && (!reply.Valid || !reply.Value)) {
			observations = append(observations, reply)
		}
	}
	return observations
}

func iosStatusObservations(ddm statusfacts.DeviceFacts) []Observation {
	observations := []Observation{}
	for _, item := range ddm.Items {
		var fact string
		switch item.StatusItem {
		case ddmPasscodePresent:
			fact = FactPasscodePresent
		case ddmPasscodeCompliant:
			fact = FactPasscodeCompliant
		default:
			continue
		}
		if item.State == "unreported" || item.ObservedAt == nil {
			continue
		}
		observation := Observation{Fact: fact, Source: SourceDDMStatus, ObservedAt: item.ObservedAt.UTC()}
		if item.State == "reported" {
			observation = booleanObservation(fact, SourceDDMStatus, *item.ObservedAt, item.Value)
		}
		observations = append(observations, observation)
	}
	return observations
}

// SourceOSObservation is the bound OS version witness: the version a device
// reported through Authenticate, DeviceInformation or declarative status under
// its current authentication generation, with the server time it was accepted.
const SourceOSObservation = "mdm-os-observation"

// OSVersionFact is a device's bound OS version witness.
type OSVersionFact struct {
	Version    string
	ObservedAt time.Time
}

// OSCurrencyObservation turns the bound OS version and the currency floor
// into the os-current observation, for iOS and macOS alike. No version is no observation (fact-missing);
// a version that cannot be compared is an unreadable observation, never a pass.
// The caller decides a missing floor before calling (reference-missing).
func OSCurrencyObservation(version *OSVersionFact, floor string) []Observation {
	if version == nil {
		return nil
	}
	observation := Observation{Fact: FactOSCurrent, Source: SourceOSObservation, ObservedAt: version.ObservedAt.UTC()}
	if current, err := softwareupdate.VersionAtLeast(version.Version, floor); err == nil {
		observation.Valid, observation.Value = true, current
	}
	return []Observation{observation}
}
