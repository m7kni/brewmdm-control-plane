package policyname

import (
	"reflect"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestPackage(t *testing.T) {
	for name, want := range map[string]string{
		"example/homebrew-tools/widget":          "example/tools/widget",
		"example/linuxbrew-tools/widget":         "example/tools/widget",
		"example/tools/homebrew-widget":          "example/tools/homebrew-widget",
		"homebrew/homebrew-core/git":             "homebrew/core/git",
		"homebrew/homebrew-cask/firefox":         "homebrew/cask/firefox",
		"git":                                    "git",
		"example/homebrew-homebrew-tools/widget": "example/homebrew-homebrew-tools/widget",
	} {
		if got := Package(name); got != want {
			t.Errorf("Package(%q) = %q, want %q", name, got, want)
		}
	}
}

func section(allowed, required, prohibited []string) protocol.EffectivePolicySectionV2 {
	return protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: allowed, Required: required, Prohibited: prohibited}
}

func upgrade(identity string, deadline *uint64) protocol.EffectivePolicyBundleV2UpgradeSafetyPackage {
	return protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: "formula", Identity: identity}, DeadlineAt: deadline}
}

func TestStoredKeepsTheProhibitionAndTheEarlierDeadline(t *testing.T) {
	packages := func(names ...string) *[]protocol.EffectivePolicyBundleV2PackageReference {
		refs := []protocol.EffectivePolicyBundleV2PackageReference{}
		for _, name := range names {
			refs = append(refs, protocol.EffectivePolicyBundleV2PackageReference{Kind: "cask", Identity: name})
		}
		return &refs
	}
	long := []string{"example/homebrew-tools/a", "example/homebrew-tools/b", "example/tools/b"}
	payload := protocol.EffectivePolicyPayloadV2{
		Formulae:          section(long, long, []string{"example/tools/a"}),
		ForbiddenPackages: packages("example/homebrew-tools/z", "example/tools/a", "example/tools/z"),
		UpgradeSafety: &protocol.EffectivePolicyBundleV2UpgradeSafety{Packages: []protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{
			upgrade("example/homebrew-tools/b", nil), upgrade("example/linuxbrew-tools/b", new(uint64(9))), upgrade("example/tools/b", new(uint64(5))),
		}},
	}
	got, changed := Stored(payload)
	want := protocol.EffectivePolicyPayloadV2{
		Formulae:          section([]string{"example/tools/a", "example/tools/b"}, []string{"example/tools/b"}, []string{"example/tools/a"}),
		ForbiddenPackages: packages("example/tools/a", "example/tools/z"),
		UpgradeSafety:     &protocol.EffectivePolicyBundleV2UpgradeSafety{Packages: []protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{upgrade("example/tools/b", new(uint64(5)))}},
	}
	if !changed || !reflect.DeepEqual(got, want) {
		t.Fatalf("Stored() = %+v, %v, want %+v", got, changed, want)
	}
	if long[0] != "example/homebrew-tools/a" || payload.UpgradeSafety.Packages[0].Package.Identity != "example/homebrew-tools/b" {
		t.Fatal("the caller's policy was modified")
	}
	if again, changed := Stored(got); changed || !reflect.DeepEqual(again, got) {
		t.Fatalf("short names changed again: %+v", again)
	}
}
