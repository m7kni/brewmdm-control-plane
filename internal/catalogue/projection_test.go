package catalogue

import (
	"errors"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestProjectionServiceDerivesPolicyMetadataAndInstalledExclusion(t *testing.T) {
	t.Parallel()
	policy := protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae:       protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/git", "homebrew/core/ripgrep"}, Required: []string{"homebrew/core/ripgrep"}},
		Casks:          protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	}
	entries, err := (ProjectionService{}).Project(policy, []Metadata{
		{Kind: "formula", Identity: "homebrew/core/git", DisplayName: "Git"},
		{Kind: "formula", Identity: "homebrew/core/ripgrep", DisplayName: "ripgrep"},
		{Kind: "formula", Identity: "homebrew/core/wget", DisplayName: "Wget"},
		{Kind: "cask", Identity: "homebrew/cask/terminal", DisplayName: "Terminal"},
	}, map[string]bool{"formula\x00homebrew/core/git": true})
	if err != nil {
		t.Fatalf("project: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries=%#v", entries)
	}
	if entries[0].Identity != "homebrew/cask/terminal" || entries[0].SelfInstallable || entries[0].SelfInstallUnavailableReason == nil {
		t.Fatalf("cask entry=%#v", entries[0])
	}
	if entries[1].Identity != "homebrew/core/ripgrep" || !entries[1].SelfInstallable || !entries[1].Required || entries[1].SelfInstallUnavailableReason != nil {
		t.Fatalf("formula entry=%#v", entries[1])
	}
}

func TestProjectionServiceRejectsDuplicateMetadataInsteadOfChoosingASecondTruth(t *testing.T) {
	t.Parallel()
	policy := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}}
	_, err := (ProjectionService{}).Project(policy, []Metadata{{Kind: "formula", Identity: "homebrew/core/git", DisplayName: "Git"}, {Kind: "formula", Identity: "homebrew/core/git", DisplayName: "Other"}}, nil)
	if !errors.Is(err, ErrInvalidProjectionInput) {
		t.Fatalf("error=%v, want %v", err, ErrInvalidProjectionInput)
	}
}
