package advisory

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEmbeddedReviewedCatalogueMapsOnlyApprovedExactFormulaRows(t *testing.T) {
	catalogue, err := LoadReviewedCatalogue(reviewedCatalogueJSON)
	if err != nil {
		t.Fatal(err)
	}
	mapper, err := NewCatalogueMapper(catalogue)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"curl", "libxml2", "openssl@3", "sqlite", "xz"} {
		mapping := mapper.Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: token, Version: "1.2.3"})
		if mapping.Status != MappingMapped || mapping.CatalogueVersion != catalogue.Version || mapping.Provenance != "catalogue:"+catalogue.Version+":formula:homebrew/core/"+token {
			t.Fatalf("%s mapping = %#v", token, mapping)
		}
	}
	for _, pkg := range []HomebrewPackage{
		{Kind: "formula", Tap: "homebrew/core", Token: "openssl", Version: "1.2.3"},
		{Kind: "formula", Tap: "homebrew/core", Token: "libjpeg-turbo", Version: "1.2.3"}, // #nosec G101 -- package token test data, not a credential.
		{Kind: "formula", Tap: "homebrew/core", Token: "sqlite3", Version: "1.2.3"},
		{Kind: "formula", Tap: "homebrew/core", Token: "curl-old", Version: "1.2.3"},
		{Kind: "formula", Tap: "acme/tools", Token: "curl", Version: "1.2.3"},
		{Kind: "cask", Tap: "homebrew/cask", Token: "firefox", Version: "130"},
	} {
		mapping := mapper.Map(pkg)
		if mapping.Status != MappingUnmapped || mapping.Identity != (PackageIdentity{}) {
			t.Fatalf("%#v mapping = %#v, want explicit unmapped", pkg, mapping)
		}
	}
}

func TestEmbeddedCatalogueMapsExpandedFormulaeToOSVPackageVersions(t *testing.T) {
	mapper, err := NewEmbeddedCatalogueMapper()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ token, project, version string }{
		{token: "assimp", project: "assimp", version: "5.2.0"},
		{token: "draco", project: "draco", version: "1.4.0"},
		{token: "espeak-ng", project: "espeak-ng", version: "1.52.0"},
		{token: "harfbuzz", project: "harfbuzz", version: "2.1.2"},
		{token: "htslib", project: "htslib", version: "1.10"},
		{token: "jpeg-turbo", project: "libjpeg-turbo", version: "3.1.4"},
		{token: "libass", project: "libass", version: "0.15.0"},
		{token: "libucl", project: "libucl", version: "0.10.0"},
		{token: "libyaml", project: "libyaml", version: "0.2.6"},
		{token: "miniz", project: "miniz", version: "2.2.0"},
		{token: "mruby", project: "mruby", version: "4.1.1"},
		{token: "opensc", project: "opensc", version: "0.27.1"},
		{token: "radare2", project: "radare2", version: "6.2.6"},
	} {
		mapping := mapper.Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: tc.token, Version: tc.version})
		want := PackageIdentity{Ecosystem: "OSS-Fuzz", Name: tc.project, Version: tc.version}
		if mapping.Status != MappingMapped || mapping.Identity != want {
			t.Errorf("%s %s mapping = %#v, want mapped identity %#v", tc.token, tc.version, mapping, want)
		}
	}
}

func TestReviewedCatalogueDoesNotExtendLegacyDecision(t *testing.T) {
	shipped, err := LoadReviewedCatalogue(reviewedCatalogueJSON)
	if err != nil {
		t.Fatal(err)
	}
	serving, err := NewEmbeddedCatalogueMapper()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range shipped.Rows {
		if row.Disposition != CatalogueDispositionApproved {
			continue
		}
		input := HomebrewPackage{Kind: row.Formula.Kind, Tap: row.Formula.Tap, Token: row.Formula.Token, Version: "1.52.0"}
		want := PackageIdentity{Ecosystem: row.Coordinate.Ecosystem, Name: row.Coordinate.Name, Version: input.Version}
		if mapping := serving.Map(input); mapping.Status != MappingMapped || mapping.Identity != want {
			t.Errorf("shipped approval %s no longer maps to its reviewed coordinate", row.Formula.Token)
		}
		input.Version += "_1"
		if mapping := serving.Map(input); mapping.Status != MappingMapped || mapping.Identity != want {
			t.Errorf("shipped approval %s passes a Homebrew revision upstream: %#v", row.Formula.Token, mapping.Identity)
		}
	}

	legacy := rowFor(t, shipped, "espeak-ng")
	for _, tc := range []struct {
		name       string
		change     func(*Catalogue)
		wantMapped bool
	}{
		{"unchanged decision", func(*Catalogue) {}, true},
		{"changed evidence", func(c *Catalogue) { c.Rows[0].Evidence = nil }, false},
		{"changed review", func(c *Catalogue) { c.Rows[0].Rationale = "new decision for the same coordinate" }, false},
		{"fresh Homebrew capture", func(c *Catalogue) { c.HomebrewSnapshot.SHA256 = strings.Repeat("a", 64) }, false},
		{"fresh OSV capture", func(c *Catalogue) { c.OSVSnapshot.SHA256 = strings.Repeat("b", 64) }, false},
		// An appended name proves neither the affected package nor that it
		// came from this capture.
		{"fresh capture with unattached package name", func(c *Catalogue) {
			c.HomebrewSnapshot.SHA256 = strings.Repeat("c", 64)
			c.Rows[0].Evidence = append(slices.Clone(legacy.Evidence), CatalogueEvidence{
				SourceField: "osv.affected.package.name", Value: "espeak-ng", UpstreamRecord: "OSV-2021-1024",
			})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := shipped
			candidate.Rows = []CatalogueRow{legacy}
			tc.change(&candidate)
			raw, err := MarshalCatalogue(candidate)
			if err != nil {
				t.Fatal(err)
			}
			loaded, loadErr := LoadReviewedCatalogue(raw)
			mapper, mapErr := NewCatalogueMapper(candidate)
			if !tc.wantMapped {
				if loadErr == nil {
					t.Error("loader accepted a changed legacy decision without verification")
				}
				if mapErr == nil {
					t.Error("mapper accepted a changed legacy decision without verification")
				}
				return
			}
			if loadErr != nil || mapErr != nil {
				t.Fatalf("loader or mapper rejected the decision: %v, %v", loadErr, mapErr)
			}
			loadedMapper, err := NewCatalogueMapper(loaded)
			if err != nil {
				t.Fatal(err)
			}
			input := HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "espeak-ng", Version: "1.52.0"}
			want := PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "espeak-ng", Version: "1.52.0"}
			for _, path := range []Mapper{mapper, loadedMapper} {
				if mapping := path.Map(input); mapping.Status != MappingMapped || mapping.Identity != want {
					t.Errorf("approved identity = %#v, want %#v", mapping.Identity, want)
				}
			}
		})
	}
}

func TestEmbeddedCatalogueLeavesUnapprovedCoreFormulaeUnmapped(t *testing.T) {
	mapper, err := NewEmbeddedCatalogueMapper()
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{
		"wget",       // Conflicting repository evidence.
		"a2ps",       // No candidate.
		"libselinux", // One project shared by distinct components.
		"redis",      // The Python package is not the server.
		"cairo", "coturn", "dav1d", "gstreamer", "keystone", "ndpi", "ntopng", "opencv",
		"openjph", "strongswan", "swift-protobuf", "tarantool", "trafficserver", "wabt", "wasmedge",
		"cairo@1.18", "espeak-ng@1", // No implicit versioned sibling.
	} {
		mapping := mapper.Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: token, Version: "1.18.4"})
		if mapping.Status != MappingUnmapped || mapping.Identity != (PackageIdentity{}) {
			t.Errorf("%s mapping = %#v, want unmapped without an identity", token, mapping)
		}
	}
}

func TestCatalogueLoaderRejectsDuplicateAndConflictingRows(t *testing.T) {
	base := testCatalogueForLoader()
	base.Rows = append(base.Rows, base.Rows[0])
	if _, err := NewCatalogueMapper(base); err == nil || !strings.Contains(err.Error(), "duplicate formula identity") {
		t.Fatalf("duplicate catalogue error = %v", err)
	}
	base = testCatalogueForLoader()
	conflict := base.Rows[0]
	conflict.Coordinate.Name = "different"
	base.Rows = append(base.Rows, conflict)
	if _, err := NewCatalogueMapper(base); err == nil || !strings.Contains(err.Error(), "duplicate formula identity") {
		t.Fatalf("conflicting active mapping error = %v", err)
	}
}

func TestNewCuratedMapperRetainsSeparateCaskMappingSurface(t *testing.T) {
	mapper := NewCuratedMapper()
	formula := mapper.Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "curl", Version: "8.10.1"})
	cask := mapper.Map(HomebrewPackage{Kind: "cask", Tap: "homebrew/cask", Token: "firefox", Version: "130.0"})
	if formula.Status != MappingMapped || cask.Status != MappingMapped {
		t.Fatalf("formula=%#v cask=%#v", formula, cask)
	}
}

func TestCatalogueCoverageCountsOnlyCoreFormulaDispositions(t *testing.T) {
	coverage := CatalogueCoverageFromCatalogue(Catalogue{
		Version: "test-v1",
		Rows: []CatalogueRow{
			{Formula: FormulaIdentity{Kind: "formula", Tap: "homebrew/core", Token: "approved"}, Disposition: CatalogueDispositionApproved},
			{Formula: FormulaIdentity{Kind: "formula", Tap: "homebrew/core", Token: "pending"}, Disposition: CatalogueDispositionPending},
			{Formula: FormulaIdentity{Kind: "formula", Tap: "homebrew/core", Token: "ambiguous"}, Disposition: CatalogueDispositionAmbiguous},
			{Formula: FormulaIdentity{Kind: "formula", Tap: "homebrew/core", Token: "rejected"}, Disposition: CatalogueDispositionRejected},
			{Formula: FormulaIdentity{Kind: "formula", Tap: "homebrew/core", Token: "stale"}, Disposition: CatalogueDispositionStale},
			{Formula: FormulaIdentity{Kind: "cask", Tap: "homebrew/cask", Token: "firefox"}, Disposition: CatalogueDispositionApproved},
			{Formula: FormulaIdentity{Kind: "formula", Tap: "acme/tools", Token: "approved"}, Disposition: CatalogueDispositionApproved},
		},
	})
	want := CatalogueCoverage{Version: "test-v1", ApprovedFormulae: 1, PendingFormulae: 1, AmbiguousFormulae: 1, RejectedFormulae: 1, StaleFormulae: 1}
	if coverage != want {
		t.Fatalf("catalogue coverage = %#v, want %#v", coverage, want)
	}
}

func testCatalogueForLoader() Catalogue {
	return Catalogue{
		SchemaVersion: CatalogueSchemaVersion,
		Version:       "test",
		GeneratedAt:   generatorTestTime,
		HomebrewSnapshot: SourceSnapshot{
			FetchedAt: generatorTestTime,
			SHA256:    strings.Repeat("a", 64),
		},
		OSVSnapshot: SourceSnapshot{
			Generation: "generation",
			SHA256:     strings.Repeat("b", 64),
		},
		Rows: []CatalogueRow{{
			Formula:         FormulaIdentity{Kind: "formula", Tap: "homebrew/core", Token: "curl"},
			Coordinate:      CatalogueCoordinate{Type: CatalogueCoordinatePackage, Ecosystem: "OSS-Fuzz", Name: "curl"},
			Disposition:     CatalogueDispositionApproved,
			CandidateStatus: CandidateUnique,
			Evidence:        []CatalogueEvidence{{SourceField: "homebrew.homepage", RawURL: "https://github.com/curl/curl", NormalizedRepository: "https://github.com/curl/curl"}},
			Reviewer:        "reviewer",
			ReviewedAt:      timePointer(generatorTestTime),
			Rationale:       "reviewed",
		}},
	}
}

func timePointer(value time.Time) *time.Time {
	return &value
}
