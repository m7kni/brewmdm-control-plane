package betaprogramme

import (
	"errors"
	"fmt"
	"io"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// PolicyMode is an explicit administrator choice. The zero value is no policy.
type PolicyMode string

const (
	Offer    PolicyMode = "offer"
	Require  PolicyMode = "require"
	Disallow PolicyMode = "disallow"
)

var (
	// ErrPolicyIneligible means the choice or target cannot use this beta flow.
	ErrPolicyIneligible = errors.New("beta programme policy is not eligible")
	// ErrProgrammeUnavailable means a selected programme has no usable material.
	ErrProgrammeUnavailable = errors.New("beta programme is unavailable")
)

// SettingsEligible answers only whether the choice fits the target's Apple
// capabilities. Availability of the selected material and policy assignment
// must be checked separately. It does not imply that the device has enrolled.
func SettingsEligible(target schema.Target, mode PolicyMode) bool {
	if !eligibleBetaTarget(target) || schema.Validate(schema.FamilyDeclaration, betaDeclarationType, target) != nil ||
		schema.ValidateKey(schema.FamilyDeclaration, betaDeclarationType, "Beta", target) != nil {
		return false
	}
	var field string
	switch mode {
	case Offer:
		field = "Beta.OfferPrograms"
	case Require:
		field = "Beta.RequireProgram"
	case Disallow:
		field = "Beta.ProgramEnrollment"
	default:
		return false
	}
	if target.Supervised && schema.ValidateKey(schema.FamilyDeclaration, betaDeclarationType, "Beta.ProgramEnrollment", target) != nil {
		return false
	}
	return (target.Supervised || mode == Offer) && schema.ValidateKey(schema.FamilyDeclaration, betaDeclarationType, field, target) == nil
}

func eligibleBetaTarget(target schema.Target) bool {
	if target.Channel != "device" || target.Scope != "system" || !target.SupervisionKnown {
		return false
	}
	mobile := target.OS == "iOS" && target.Platform == "ios" && (target.ModelFamily == "iPhone" || target.ModelFamily == "iPad")
	mac := target.OS == "macOS" && target.Platform == "macos" && target.ModelFamily == "Mac"
	return (mac || mobile) && (target.Supervised && target.Enrollment == "supervised" || mobile && !target.Supervised && target.Enrollment == "device")
}

// PrivateBetaSettings is the beta dictionary for an authenticated device only.
// Do not marshal it for an operator read, an audit record or a log.
type PrivateBetaSettings schema.DeclarationComAppleConfigurationSoftwareupdateSettingsBeta

func (PrivateBetaSettings) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[beta settings redacted]")
}

// SettingsForTarget constructs one Beta dictionary for a device declaration.
// The caller provides material from the current private binding, never from
// admin input. Require enrols in a programme but does not select a seed update.
func SettingsForTarget(target schema.Target, mode PolicyMode, programme ade.BetaProgrammeScope, token []byte) (*PrivateBetaSettings, error) {
	if !SettingsEligible(target, mode) || mode != Disallow && programme.OS != target.OS {
		return nil, ErrPolicyIneligible
	}
	if mode != Disallow && (programme.SeedingPeriod == "" || len(token) == 0) {
		return nil, ErrProgrammeUnavailable
	}
	switch mode {
	case Offer:
		out := &PrivateBetaSettings{OfferPrograms: []schema.DeclarationComAppleConfigurationSoftwareupdateSettingsBetaOfferProgramsItem{{Description: programme.SeedingPeriod, Token: string(token)}}}
		if target.Supervised {
			value := "Allowed"
			out.ProgramEnrollment = &value
		}
		// For unsupervised iOS, Apple makes Allowed implicit. Sending even
		// an explicit Allowed is invalid on that target.
		return out, nil
	case Require:
		value := "AlwaysOn"
		return &PrivateBetaSettings{ProgramEnrollment: &value, RequireProgram: &schema.DeclarationComAppleConfigurationSoftwareupdateSettingsBetaRequireProgram{Description: programme.SeedingPeriod, Token: string(token)}}, nil
	case Disallow:
		value := "AlwaysOff"
		return &PrivateBetaSettings{ProgramEnrollment: &value}, nil
	default:
		return nil, ErrPolicyIneligible
	}
}

// PrivateADEBetaRequirement is the 403 body for the verified MachineInfo
// response only. Do not marshal it for an operator read, audit record or log.
type PrivateADEBetaRequirement schema.ErrorSoftwareupdateRequired

func (PrivateADEBetaRequirement) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[ADE beta update requirement redacted]")
}

// ADEBetaRequirement encodes a separately selected minimum beta update. The
// caller verifies assignment, the signed setup capability and device/release
// applicability before reading material. A missing or met minimum may never
// produce a beta-bearing 403, even with a require-enrolment policy.
func ADEBetaRequirement(target schema.Target, mode PolicyMode, canRequestUpdate bool, minimum, build string, programme ade.BetaProgrammeScope, token []byte) (*PrivateADEBetaRequirement, error) {
	if programme.OS != target.OS || !ADEBetaMinimumEligible(target, mode, canRequestUpdate, minimum, build) {
		return nil, ErrPolicyIneligible
	}
	if programme.SeedingPeriod == "" || len(token) == 0 {
		return nil, ErrProgrammeUnavailable
	}
	details := schema.ErrorSoftwareupdateRequiredDetails{
		OSVersion: minimum,
		RequireBetaProgram: &schema.ErrorSoftwareupdateRequiredDetailsRequireBetaProgram{
			Description: programme.SeedingPeriod,
			Token:       string(token),
		},
	}
	if build != "" {
		details.BuildVersion = &build
	}
	return &PrivateADEBetaRequirement{Code: "com.apple.softwareupdate.required", Details: details}, nil
}

// ADEBetaMinimumEligible checks the wire and minimum-version rules without
// opening material. Assignment and release availability are separate checks.
func ADEBetaMinimumEligible(target schema.Target, mode PolicyMode, canRequestUpdate bool, minimum, build string) bool {
	if mode != Require || !canRequestUpdate || !target.ADE || !target.Supervised || !eligibleBetaTarget(target) ||
		schema.Validate(schema.FamilyError, "softwareupdate.required", target) != nil ||
		schema.ValidateKey(schema.FamilyError, "softwareupdate.required", "details.RequireBetaProgram", target) != nil ||
		build != "" && !updateenforcement.ValidBuild(build) {
		return false
	}
	order, err := updateenforcement.CompareVersions(target.OSVersion, minimum)
	return err == nil && order < 0
}
