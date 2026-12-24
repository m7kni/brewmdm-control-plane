package posture

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// Fact names. A fact is a typed device state, independent of the source that
// reports it; one fact may have several sources.
const (
	FactSystemIntegrityProtection = "system-integrity-protection-enabled"
	FactFileVault                 = "filevault-enabled"
	FactFirewall                  = "firewall-enabled"
)

// Sources. Each is an existing typed store: acknowledged MDM SecurityInfo
// inventory and the projected declarative status report.
const (
	SourceSecurityInfo = "mdm-security-info"
	SourceDDMStatus    = "ddm-status"
)

const (
	securityInfoSIP       = "SecurityInfo/SecurityInfo/SystemIntegrityProtectionEnabled"
	securityInfoFileVault = "SecurityInfo/SecurityInfo/FDE_Enabled"
	ddmFileVault          = "diskmanagement.filevault.enabled"
	// ddmSoftwareUpdateDeviceID is the Mac's software-update device
	// identifier, the value the catalogue's SupportedDevices lists.
	ddmSoftwareUpdateDeviceID = "softwareupdate.device-id"
)

// MacOSPolicy is the built-in macOS compliance policy. Every Mac is held to it.
// A Mac that needs different encryption treatment, such as a server, takes an
// Owner exception on that device, not a second rule set. Three checks that no
// source reports are retired from the current policy:
//
//   - gatekeeper-app-source: neither SecurityInfo nor declarative status
//     reports the allowed app source. The agent's gatekeeperEnabled fact
//     reports assessment enablement, not the allowed tier. System Policy
//     Control configures the tier but does not observe it.
//   - password-required: the pinned Apple schema marks SecurityInfo's
//     PasscodePresent, PasscodeCompliant and PasscodeCompliantWithProfiles
//     and declarative passcode.is-present and passcode.is-compliant as
//     unavailable on macOS. The agent has no equivalent fact.
//   - password-expiration: neither SecurityInfo, declarative status nor the
//     agent reports enforced password expiry on macOS. A delivered password
//     policy is a setting, not proof of observed enforcement.
//
// Existing exception and policy history retain the original rule IDs.
// Version 3 remains the assessed rule contract used by benchmark bindings;
// the retired rows never contributed an observed check to it.
//
// One rule follows the recorded release catalogue:
//
//   - os-current: the Mac runs no older than the newest macOS release the
//     recorded catalogue offers for its hardware less the Owner-set macOS
//     update delay, the same rule as iOS (see IOSPolicy). The hardware is the
//     software-update device identifier the Mac reports as the
//     softwareupdate.device-id declarative status item under its current
//     authentication generation (the identifier enforce-latest groups Macs
//     by), and the OS version is the bound OS observation. A missing
//     catalogue, delay or hardware identifier is unknown with reason
//     reference-missing, and a missing OS version with reason fact-missing.
//     Deferrals set outside BrewMDM (a restrictions profile or another
//     declaration) are not read: the Owner's delay is the only one applied.
//
// The Homebrew health rules (see HomebrewObservations) rest on the Mac's
// correlated agent, so a Mac without one is unknown on each:
//
//   - agent-reporting: the agent reported within the liveness bound
//     (notifications.endpointStoppedReportingSeconds).
//   - homebrew-policy-conformance: the agent applied its effective Homebrew
//     policy revision.
//   - critical-vulnerabilities: no open critical vulnerability finding is
//     older than the Owner's grace period
//     (compliance.criticalVulnerabilityGraceDays).
//   - homebrew-current: Homebrew is not behind the supported release, which the
//     Owner sets (compliance.minimumHomebrewVersion). No release ships set, so
//     the rule ships switched off and no Mac is held at unknown by it. Switched
//     on with none set, it is unknown with reason reference-missing.
//
// Endpoint threat-protection levels are not rules here.
var MacOSPolicy = Policy{
	ID:       "macos",
	Platform: "macos",
	Version:  3,
	Rules: []Rule{
		{ID: "system-integrity-protection", Fact: FactSystemIntegrityProtection, Expect: ExpectTrue, Collected: true},
		{ID: "storage-encryption", Fact: FactFileVault, Expect: ExpectTrue, Collected: true},
		{ID: "firewall", Fact: FactFirewall, Expect: ExpectTrue, Collected: true},
		{ID: "os-current", Fact: FactOSCurrent, Expect: ExpectTrue, Collected: true},
		{ID: "agent-reporting", Fact: FactAgentReporting, Expect: ExpectTrue, Collected: true},
		{ID: "homebrew-policy-conformance", Fact: FactHomebrewPolicyApplied, Expect: ExpectTrue, Collected: true},
		{ID: "critical-vulnerabilities", Fact: FactNoOverdueCriticalVulnerability, Expect: ExpectTrue, Collected: true},
		{ID: "homebrew-current", Fact: FactHomebrewCurrent, Expect: ExpectTrue, Collected: true, DefaultOff: true},
	},
}

// MacOSHardware is the Mac's software-update device identifier from the
// projected declarative status document, or nil when it is not reported or
// not readable: an item that is unreported, invalid or not a non-empty string
// names no hardware.
func MacOSHardware(ddm statusfacts.DeviceFacts) *string {
	for _, item := range ddm.Items {
		if item.StatusItem != ddmSoftwareUpdateDeviceID || item.State != "reported" || item.ObservedAt == nil {
			continue
		}
		var value string
		if json.Unmarshal(item.Value, &value) != nil || value == "" {
			return nil
		}
		return &value
	}
	return nil
}

// PolicyFor returns the policy for a platform: macOS, and iOS for iPhone and
// iPad. A platform with no policy is not evaluated.
func PolicyFor(platform string) (Policy, bool) {
	switch platform {
	case MacOSPolicy.Platform:
		return MacOSPolicy, true
	case IOSPolicy.Platform:
		return IOSPolicy, true
	}
	return Policy{}, false
}

// Policies lists every policy, in the order the console shows them.
func Policies() []Policy { return []Policy{MacOSPolicy, IOSPolicy} }

// RuleKnown reports whether ruleID names a rule of the policy.
func (policy Policy) RuleKnown(ruleID string) bool {
	for _, rule := range policy.Rules {
		if rule.ID == ruleID {
			return true
		}
	}
	return false
}

// shipsOff reports whether ruleID is switched off until an Owner switches it
// on.
func (policy Policy) shipsOff(ruleID string) bool {
	for _, rule := range policy.Rules {
		if rule.ID == ruleID {
			return rule.DefaultOff
		}
	}
	return false
}

// InventoryFact is one stored MDM inventory row for the device's enrolment.
type InventoryFact struct {
	Path       string
	Value      json.RawMessage
	ObservedAt time.Time
}

// MacOSObservations maps the stored inventory rows and the projected
// declarative status document into observations. A row or item present but
// unreadable is an invalid observation, never a value; an absent one is no
// observation at all.
func MacOSObservations(inventory []InventoryFact, ddm statusfacts.DeviceFacts) []Observation {
	observations := []Observation{}
	for _, row := range inventory {
		switch row.Path {
		case securityInfoSIP:
			observations = append(observations, booleanObservation(FactSystemIntegrityProtection, SourceSecurityInfo, row.ObservedAt, row.Value))
		case securityInfoFileVault:
			observations = append(observations, booleanObservation(FactFileVault, SourceSecurityInfo, row.ObservedAt, row.Value))
		case statusfacts.FirewallInventoryPath:
			observation := Observation{Fact: FactFirewall, Source: SourceSecurityInfo, ObservedAt: row.ObservedAt.UTC()}
			if fact, err := statusfacts.DecodeFirewall(row.Value); err == nil && fact.State == "reported" && fact.Settings != nil && fact.Settings.FirewallEnabled != nil {
				observation.Valid, observation.Value = true, *fact.Settings.FirewallEnabled
			}
			observations = append(observations, observation)
		}
	}
	for _, item := range ddm.Items {
		if item.StatusItem != ddmFileVault || item.State == "unreported" || item.ObservedAt == nil {
			continue
		}
		observation := Observation{Fact: FactFileVault, Source: SourceDDMStatus, ObservedAt: item.ObservedAt.UTC()}
		if item.State == "reported" {
			observation = booleanObservation(FactFileVault, SourceDDMStatus, *item.ObservedAt, item.Value)
		}
		observations = append(observations, observation)
	}
	return observations
}

func booleanObservation(fact, source string, observedAt time.Time, raw json.RawMessage) Observation {
	observation := Observation{Fact: fact, Source: source, ObservedAt: observedAt.UTC()}
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		observation.Valid, observation.Value = true, true
	case "false":
		observation.Valid = true
	}
	return observation
}
