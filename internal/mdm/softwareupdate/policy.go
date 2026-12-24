package softwareupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

const (
	EnforcementDeclarationType = updateenforcement.DeclarationType
	SettingsDeclarationType    = "com.apple.configuration.softwareupdate.settings"
)

type PolicyKind string

const (
	PolicyEnforcement PolicyKind = "enforcement"
	PolicySettings    PolicyKind = "settings"
)

type EnforcementPolicy struct {
	TargetOSVersion     string  `json:"targetOSVersion"`
	TargetBuildVersion  *string `json:"targetBuildVersion"`
	TargetLocalDateTime string  `json:"targetLocalDateTime"`
	DeadlineBasis       string  `json:"deadlineBasis"`
}
type DeferralDays struct {
	Combined *int64 `json:"combined"`
	Major    *int64 `json:"major"`
	Minor    *int64 `json:"minor"`
	System   *int64 `json:"system"`
}
type AutomaticActions struct {
	Download              *string `json:"download"`
	InstallOSUpdates      *string `json:"installOSUpdates"`
	InstallSecurityUpdate *string `json:"installSecurityUpdate"`
}
type SettingsPolicy struct {
	Notifications              string           `json:"notifications"`
	DelayDays                  *int64           `json:"delayDays"`
	Deferrals                  DeferralDays     `json:"deferrals"`
	AutomaticActions           AutomaticActions `json:"automaticActions"`
	AllowStandardUserOSUpdates *bool            `json:"allowStandardUserOSUpdates"`
	RecommendedCadence         *string          `json:"recommendedCadence"`
}
type Policy struct {
	Kind        PolicyKind
	Enforcement *EnforcementPolicy
	Settings    *SettingsPolicy
}

var ErrUnrecognisedPolicy = errors.New("unrecognised software update policy")

// ParsePolicy reads the stored declaration payload; it never contacts a device.
// Absent keys stay absent: no Apple default is presented as a configured value.
func ParsePolicy(declarationType string, payload []byte) (Policy, error) {
	switch declarationType {
	case EnforcementDeclarationType:
		enforcement, err := updateenforcement.Parse(payload)
		if err != nil {
			return Policy{}, err
		}
		return Policy{Kind: PolicyEnforcement, Enforcement: &EnforcementPolicy{TargetOSVersion: enforcement.TargetOSVersion, TargetBuildVersion: enforcement.TargetBuildVersion, TargetLocalDateTime: enforcement.TargetLocalDateTime, DeadlineBasis: "device-local"}}, nil
	case SettingsDeclarationType:
		var raw struct {
			Notifications *bool `json:"Notifications"`
			Deferrals     *struct {
				Combined *int64 `json:"CombinedPeriodInDays"`
				Major    *int64 `json:"MajorPeriodInDays"`
				Minor    *int64 `json:"MinorPeriodInDays"`
				System   *int64 `json:"SystemPeriodInDays"`
			} `json:"Deferrals"`
			RecommendedCadence *string `json:"RecommendedCadence"`
			AutomaticActions   *struct {
				Download              *string `json:"Download"`
				InstallOSUpdates      *string `json:"InstallOSUpdates"`
				InstallSecurityUpdate *string `json:"InstallSecurityUpdate"`
			} `json:"AutomaticActions"`
			AllowStandardUserOSUpdates *bool `json:"AllowStandardUserOSUpdates"`
		}
		if err := decodeSingleObject(payload, &raw); err != nil {
			return Policy{}, err
		}
		settings := SettingsPolicy{Notifications: "unspecified", AllowStandardUserOSUpdates: raw.AllowStandardUserOSUpdates, RecommendedCadence: raw.RecommendedCadence}
		if raw.Notifications != nil {
			settings.Notifications = "enabled"
			if !*raw.Notifications {
				settings.Notifications = "suppressed"
			}
		}
		if raw.Deferrals != nil {
			for _, days := range []*int64{raw.Deferrals.Combined, raw.Deferrals.Major, raw.Deferrals.Minor, raw.Deferrals.System} {
				if days != nil && *days < 0 {
					return Policy{}, errors.New("invalid deferral")
				}
			}
			settings.Deferrals = DeferralDays{Combined: raw.Deferrals.Combined, Major: raw.Deferrals.Major, Minor: raw.Deferrals.Minor, System: raw.Deferrals.System}
			// Only the combined period is a single delay; the others are per-class.
			settings.DelayDays = raw.Deferrals.Combined
		}
		if raw.AutomaticActions != nil {
			settings.AutomaticActions = AutomaticActions{Download: raw.AutomaticActions.Download, InstallOSUpdates: raw.AutomaticActions.InstallOSUpdates, InstallSecurityUpdate: raw.AutomaticActions.InstallSecurityUpdate}
		}
		return Policy{Kind: PolicySettings, Settings: &settings}, nil
	default:
		return Policy{}, ErrUnrecognisedPolicy
	}
}
func decodeSingleObject(payload []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if err := decoder.Decode(target); err != nil {
		return errors.New("invalid software update policy payload")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("invalid software update policy payload")
	}
	return nil
}

// DeadlineExtends is updateenforcement.Extends over the parsed view: a
// replacement compared by OS version only, so it cannot disagree with the guards.
func DeadlineExtends(prior, next EnforcementPolicy) bool {
	return updateenforcement.Extends(enforcementOf(prior), enforcementOf(next))
}

func enforcementOf(policy EnforcementPolicy) updateenforcement.Enforcement {
	return updateenforcement.Enforcement{TargetOSVersion: policy.TargetOSVersion, TargetBuildVersion: policy.TargetBuildVersion, TargetLocalDateTime: policy.TargetLocalDateTime}
}
