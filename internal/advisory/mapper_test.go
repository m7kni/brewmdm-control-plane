package advisory

import "testing"

func TestCuratedMapperMapsKnownCoreFormulaWithProvenance(t *testing.T) {
	mapper := NewCuratedMapper()

	result := mapper.Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "curl", Version: "8.10.1"})
	if result.Status != MappingMapped {
		t.Fatalf("mapping status = %q, want %q", result.Status, MappingMapped)
	}
	if result.Identity != (PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "8.10.1"}) {
		t.Fatalf("identity = %#v", result.Identity)
	}
	if result.Confidence != ConfidenceCurated || result.Provenance == "" || result.CatalogueVersion == "" {
		t.Fatalf("mapping provenance = %#v, want curated, non-empty provenance and version", result)
	}
}

func TestCuratedMapperMakesUnsupportedPackagesExplicitlyUnmapped(t *testing.T) {
	mapper := NewCuratedMapper()

	for _, pkg := range []HomebrewPackage{
		{Kind: "cask", Tap: "homebrew/cask", Token: "unmapped-cask", Version: "130"},         // #nosec G101 -- package token test data, not a credential.
		{Kind: "formula", Tap: "homebrew/core", Token: "unseeded-formula", Version: "1.0.0"}, // #nosec G101 -- package token test data, not a credential.
		{Kind: "formula", Tap: "acme/tools", Token: "curl", Version: "8.10.1"},
	} {
		result := mapper.Map(pkg)
		if result.Status != MappingUnmapped {
			t.Fatalf("Map(%#v) status = %q, want explicit %q", pkg, result.Status, MappingUnmapped)
		}
		if result.Identity != (PackageIdentity{}) || result.Confidence != "" || result.Provenance != "" {
			t.Fatalf("Map(%#v) = %#v, want no inferred identity", pkg, result)
		}
	}
}

func TestCuratedMapperMapsReviewedCaskToVersionedCPE(t *testing.T) {
	result := NewCuratedMapper().Map(HomebrewPackage{Kind: "cask", Tap: "homebrew/cask", Token: "firefox", Version: "130.0"})
	if result.Status != MappingMapped || result.Identity.Ecosystem != "CPE" || result.Identity.Name != "cpe:2.3:a:mozilla:firefox" || result.Identity.Version != "130.0" {
		t.Fatalf("cask mapping = %#v", result)
	}
	if result.Confidence != ConfidenceCurated || result.Provenance == "" || result.CatalogueVersion == "" {
		t.Fatalf("cask mapping provenance = %#v", result)
	}
}
