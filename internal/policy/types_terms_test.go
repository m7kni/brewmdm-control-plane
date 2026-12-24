package policy

import (
	"strings"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAuthoringInputCarriesAdditivePolicyTermsWithoutAliasing(t *testing.T) {
	formulae := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	casks := formulae
	licences := []string{"GPL-3.0-only"}
	packages := []protocol.EffectivePolicyBundleV2PackageReference{{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/example"}}
	taps := []string{"homebrew/core"}

	input, err := NewAuthoringInputWithTerms(formulae, casks, &licences, &packages, &taps)
	if err != nil {
		t.Fatalf("author additive terms: %v", err)
	}
	licences[0], packages[0].Identity, taps[0] = "MIT", "homebrew/core/changed", "example/tools"

	if input.payload.ForbiddenLicences == nil || (*input.payload.ForbiddenLicences)[0] != "GPL-3.0-only" {
		t.Fatalf("forbidden licences were absent or aliased: %#v", input.payload.ForbiddenLicences)
	}
	if input.payload.ForbiddenPackages == nil || (*input.payload.ForbiddenPackages)[0].Identity != "homebrew/core/example" {
		t.Fatalf("forbidden packages were absent or aliased: %#v", input.payload.ForbiddenPackages)
	}
	if input.payload.AllowedTaps == nil || (*input.payload.AllowedTaps)[0] != "homebrew/core" {
		t.Fatalf("allowed taps were absent or aliased: %#v", input.payload.AllowedTaps)
	}

	copied := copyPolicyPayload(input.payload)
	(*input.payload.ForbiddenLicences)[0] = "Apache-2.0"
	if copied.ForbiddenLicences == nil || (*copied.ForbiddenLicences)[0] != "GPL-3.0-only" {
		t.Fatalf("copied payload aliases terms: %#v", copied.ForbiddenLicences)
	}
}

func TestAuthoringInputAdministratorContactUsesProtocolValidation(t *testing.T) {
	section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	contact := &protocol.EffectivePolicyBundleV2AdministratorContact{Email: "it-support@example.com"}
	input, err := NewAuthoringInputWithTermsAndAdministratorContact(section, section, nil, nil, nil, contact)
	if err != nil || input.payload.AdministratorContact == nil || input.payload.AdministratorContact.Email != contact.Email {
		t.Fatalf("valid administrator contact = %#v, %v", input.payload.AdministratorContact, err)
	}
	if _, err := NewAuthoringInputWithTermsAndAdministratorContact(section, section, nil, nil, nil, &protocol.EffectivePolicyBundleV2AdministratorContact{Email: "invalid@example"}); err == nil {
		t.Fatal("invalid administrator contact was accepted")
	}
	overLimit := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62)
	if len(overLimit) != 255 {
		t.Fatalf("over-limit email bytes = %d", len(overLimit))
	}
	if _, err := NewAuthoringInputWithTermsAndAdministratorContact(section, section, nil, nil, nil, &protocol.EffectivePolicyBundleV2AdministratorContact{Email: overLimit}); err == nil {
		t.Fatal("over-limit administrator contact was accepted")
	}
	absent, err := NewAuthoringInputWithTermsAndAdministratorContact(section, section, nil, nil, nil, nil)
	if err != nil || absent.payload.AdministratorContact != nil {
		t.Fatalf("absent administrator contact = %#v, %v", absent.payload.AdministratorContact, err)
	}
}

func TestAuthoringInputPreservesAbsentAndExplicitEmptyTerms(t *testing.T) {
	section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	absent, err := NewAuthoringInput(section, section)
	if err != nil {
		t.Fatal(err)
	}
	if absent.payload.ForbiddenLicences != nil || absent.payload.ForbiddenPackages != nil || absent.payload.AllowedTaps != nil {
		t.Fatalf("legacy authoring unexpectedly added terms: %#v", absent.payload)
	}
	emptyStrings := []string{}
	emptyPackages := []protocol.EffectivePolicyBundleV2PackageReference{}
	explicit, err := NewAuthoringInputWithTerms(section, section, &emptyStrings, &emptyPackages, &emptyStrings)
	if err != nil {
		t.Fatal(err)
	}
	if explicit.payload.ForbiddenLicences == nil || explicit.payload.ForbiddenPackages == nil || explicit.payload.AllowedTaps == nil {
		t.Fatalf("explicit empty terms were dropped: %#v", explicit.payload)
	}
}

func TestAuthoringInputCarriesValidatedUpgradeSafetyWithoutAliasing(t *testing.T) {
	section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	deadline := uint64(1_700_000_000)
	safety := &protocol.EffectivePolicyBundleV2UpgradeSafety{
		QuietHours: protocol.EffectivePolicyBundleV2UpgradeSafetyQuietHours{StartMinute: 60, EndMinute: 120, TimeZone: "Europe/London"},
		Packages: []protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{{
			Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/hello"}, TargetVersion: "2.12.3", UpgradeRequirementID: "11111111-1111-1111-1111-111111111111", DeadlineAt: &deadline,
			BlockingBehavior:  protocol.EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorDefer,
			BlockingProcesses: []protocol.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess{{Kind: "bundle-identifier", Value: "com.example.Hello"}},
		}},
	}
	input, err := NewAuthoringInputWithUpgradeSafety(section, section, nil, nil, nil, nil, safety)
	if err != nil {
		t.Fatalf("author upgrade safety: %v", err)
	}
	safety.Packages[0].BlockingProcesses[0].Value = "com.example.Changed"
	deadline++
	if input.payload.UpgradeSafety == nil || input.payload.UpgradeSafety.Packages[0].BlockingProcesses[0].Value != "com.example.Hello" || *input.payload.UpgradeSafety.Packages[0].DeadlineAt != 1_700_000_000 {
		t.Fatalf("upgrade safety was absent or aliased: %#v", input.payload.UpgradeSafety)
	}
	invalid := *input.payload.UpgradeSafety
	invalid.Packages = append([]protocol.EffectivePolicyBundleV2UpgradeSafetyPackage(nil), invalid.Packages...)
	invalid.Packages[0].BlockingProcesses = nil
	if _, err := NewAuthoringInputWithUpgradeSafety(section, section, nil, nil, nil, nil, &invalid); err == nil {
		t.Fatal("defer policy without a blocker was accepted")
	}
}
