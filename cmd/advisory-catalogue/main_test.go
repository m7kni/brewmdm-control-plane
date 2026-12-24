package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
)

func fixtureArgs(output string) []string {
	return []string{"-homebrew", "../../internal/advisory/testdata/homebrew-formulae.json", "-osv", "../../internal/advisory/testdata/osv-export.json", "-output", output, "-osv-generation", "fixture", "-generated-at", "2024-01-01T00:00:00Z"}
}

func TestRunWritesCatalogueFromFixtures(t *testing.T) {
	output := filepath.Join(t.TempDir(), "catalogue.json")
	if err := run(fixtureArgs(output), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output) // #nosec G304 -- output is a file in this test's own t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	if _, err := advisory.ParseCatalogue(raw); err != nil {
		t.Fatal(err)
	}
}

func TestRunRequiresEvidenceToCarryReviewedFormulae(t *testing.T) {
	// Package identities and source origins are from the recorded candidate and
	// reviewed catalogue. The OSV entries are reduced offline fixtures, not a
	// claim that the current releases of these packages are affected.
	const homebrew = `[
		{"name":"redis","urls":{"head":{"url":"https://github.com/redis/redis.git"},"stable":{"url":"https://download.redis.io/releases/redis-8.12.2.tar.gz"}},"versions":{"stable":"8.12.2"}},
		{"name":"act","urls":{"head":{"url":"https://github.com/nektos/act.git"},"stable":{"url":"https://github.com/nektos/act/archive/refs/tags/v0.2.99.tar.gz"}},"versions":{"stable":"0.2.99"}},
		{"name":"espeak-ng","urls":{"head":{"url":"https://github.com/espeak-ng/espeak-ng.git"},"stable":{"url":"https://github.com/espeak-ng/espeak-ng/archive/refs/tags/1.52.0.tar.gz"}},"versions":{"stable":"1.52.0"}},
		{"name":"other-component","urls":{"head":{"url":"https://github.com/espeak-ng/espeak-ng.git"},"stable":{"url":"https://github.com/espeak-ng/espeak-ng/archive/refs/tags/1.52.0.tar.gz"}},"versions":{"stable":"1.52.0"}},
		{"name":"opensc","urls":{"head":{"url":"https://github.com/OpenSC/OpenSC.git"},"stable":{"url":"https://github.com/OpenSC/OpenSC/releases/download/0.27.1/other-0.27.1.tar.gz"}},"versions":{"stable":"0.27.1"}},
		{"name":"libucl","urls":{"head":{"url":"https://github.com/vstakhov/libucl.git"},"stable":{"url":"https://github.com/vstakhov/libucl/archive/refs/tags/0.10.0.tar.gz"}},"versions":{"stable":"0.10.0"}},
		{"name":"fixture-tool","urls":{"head":{"url":"https://github.com/example/tool.git"},"stable":{"url":"https://github.com/example/tool/releases/download/v2.1/fixture-tool-2.1.tar.gz"}},"versions":{"stable":"2.1"}}
	]`
	const osv = `[
		{"id":"OSV-FIXTURE-CLIENT","affected":[{"package":{"ecosystem":"PyPI","name":"redis"}}],"references":[{"type":"PACKAGE","url":"https://github.com/redis/redis"}]},
		{"id":"OSV-FIXTURE-UNROUTED","affected":[{"package":{"ecosystem":"Go","name":"github.com/nektos/act"},"ranges":[{"type":"GIT","repo":"https://github.com/nektos/act"}],"versions":["0.2.99"]}]},
		{"id":"OSV-FIXTURE-VERIFIED","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"espeak-ng"},"ranges":[{"type":"GIT","repo":"https://github.com/espeak-ng/espeak-ng"}],"versions":["1.52.0"]}]},
		{"id":"OSV-FIXTURE-ASSET","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"opensc"},"ranges":[{"type":"GIT","repo":"https://github.com/OpenSC/OpenSC"}],"versions":["0.27.1"]}]},
		{"id":"OSV-FIXTURE-SPLIT","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"libucl-helper"},"ranges":[{"type":"GIT","repo":"https://github.com/vstakhov/libucl"}]},{"package":{"ecosystem":"OSS-Fuzz","name":"libucl"},"versions":["0.10.0"]}]},
		{"id":"OSV-FIXTURE-VERSION","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"fixture-tool"},"ranges":[{"type":"GIT","repo":"https://github.com/example/tool"}],"versions":["v2.1"]},{"package":{"ecosystem":"OSS-Fuzz","name":"sibling"},"versions":["2.1"]}]},
		{"id":"OSV-FIXTURE-WITHDRAWN","withdrawn":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"fixture-tool"},"ranges":[{"type":"GIT","repo":"https://github.com/example/tool"}],"versions":["2.1"]}]}
	]`
	dir := t.TempDir()
	homebrewPath, osvPath, priorPath := filepath.Join(dir, "formula.json"), filepath.Join(dir, "osv.json"), filepath.Join(dir, "prior.json")
	for path, data := range map[string]string{homebrewPath: homebrew, osvPath: osv} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-homebrew", homebrewPath, "-osv", osvPath, "-output", "-", "-osv-generation", "fixture", "-generated-at", "2024-01-01T00:00:00Z", "-homebrew-fetched-at", "2024-01-01T00:00:00Z"}
	var output, summary bytes.Buffer
	if err := run(args, &output, &summary); err != nil {
		t.Fatal(err)
	}
	prior, err := advisory.ParseCatalogue(output.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(prior.Rows) != 7 {
		t.Fatalf("candidate rows = %d, want seven", len(prior.Rows))
	}
	for i := range prior.Rows {
		row := &prior.Rows[i]
		if row.CandidateStatus != advisory.CandidateUnique || row.Disposition != advisory.CatalogueDispositionPending {
			t.Fatalf("%s must start as a unique pending candidate", row.Formula.Token)
		}
		row.Disposition = advisory.CatalogueDispositionApproved
		row.Reviewer = "fixture-reviewer"
		row.ReviewedAt = new(time.Time)
		*row.ReviewedAt = prior.GeneratedAt
		row.Rationale = "fixture decision to approve"
	}
	for _, row := range prior.Rows {
		if row.Formula.Token != "libucl" {
			continue
		}
		// The repository and the intended package are in the same record,
		// but on different affected entries. Changing the coordinate and
		// adding an unattached package name must not turn this into proof.
		row.Coordinate.Name = "libucl"
		row.Evidence = append(row.Evidence,
			advisory.CatalogueEvidence{SourceField: "osv.affected.package.name", Value: "libucl", UpstreamRecord: "OSV-FIXTURE-SPLIT"})
		split := prior
		split.Rows = []advisory.CatalogueRow{row}
		raw, err := advisory.MarshalCatalogue(split)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := advisory.LoadReviewedCatalogue(raw); err == nil {
			t.Error("loader joined sibling affected entries")
		}
		if _, err := advisory.NewCatalogueMapper(split); err == nil {
			t.Error("mapper joined sibling affected entries")
		}
	}
	priorRaw, err := advisory.MarshalCatalogue(prior)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := advisory.LoadReviewedCatalogue(priorRaw); err == nil {
		t.Error("serving loader accepted unverified approvals")
	}
	if err := os.WriteFile(priorPath, priorRaw, 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	summary.Reset()
	if err := run(append(args, "-prior", priorPath), &output, &summary); err != nil {
		t.Fatal(err)
	}
	reviewed, err := advisory.LoadReviewedCatalogue(output.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	mapper, err := advisory.NewCatalogueMapper(reviewed)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range reviewed.Rows {
		want := advisory.CatalogueDispositionPending
		if row.Formula.Token == "espeak-ng" {
			want = advisory.CatalogueDispositionApproved
		}
		if row.Disposition != want {
			t.Errorf("%s disposition = %q, want %q", row.Formula.Token, row.Disposition, want)
		}
		mapping := mapper.Map(advisory.HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: row.Formula.Token, Version: "1.52.0"})
		if want == advisory.CatalogueDispositionApproved {
			expected := advisory.PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "espeak-ng", Version: "1.52.0"}
			if mapping.Status != advisory.MappingMapped || mapping.Identity != expected || row.Reviewer != "fixture-reviewer" || row.ReviewedAt == nil {
				t.Error("verified approval did not retain the reviewed identity and decision")
			}
			// The approval names the package, not one release of it. A Homebrew
			// revision is packaging, so the provider sees the upstream version.
			for installed, upstream := range map[string]string{"1.52.0_1": "1.52.0", "1.52.1": "1.52.1", "2.0_3": "2.0"} {
				got := mapper.Map(advisory.HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "espeak-ng", Version: installed})
				expected.Version = upstream
				if got.Status != advisory.MappingMapped || got.Identity != expected {
					t.Errorf("installed version %s mapping = %#v, want %#v", installed, got, expected)
				}
			}
			for _, source := range []string{"homebrew", "osv"} {
				changed := reviewed
				if source == "homebrew" {
					changed.HomebrewSnapshot.SHA256 = strings.Repeat("d", 64)
				} else {
					changed.OSVSnapshot.SHA256 = strings.Repeat("e", 64)
				}
				raw, err := advisory.MarshalCatalogue(changed)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := advisory.LoadReviewedCatalogue(raw); err == nil {
					t.Errorf("loader transplanted evidence to another %s capture", source)
				}
				if _, err := advisory.NewCatalogueMapper(changed); err == nil {
					t.Errorf("mapper transplanted evidence to another %s capture", source)
				}
			}
		} else if mapping.Status != advisory.MappingUnmapped || row.Reviewer != "" || row.ReviewedAt != nil {
			t.Errorf("%s still carries a mapping or approval metadata", row.Formula.Token)
		}
	}
	if !strings.Contains(summary.String(), "approved: 1; pending: 6; unverified unique: 6") {
		t.Errorf("unexpected final coverage summary: %q", summary.String())
	}

	// Replay the actual reviewed output as the next prior catalogue. Homebrew
	// now builds a newer release of the same upstream package, which the older
	// OSV record does not list. A Homebrew revision is also not a new package.
	if err := os.WriteFile(priorPath, output.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(homebrew, `tags/1.52.0.tar.gz"}},"versions":{"stable":"1.52.0"}`, `tags/1.53.0.tar.gz"}},"versions":{"stable":"1.53.0"},"revision":1`, 1)
	if err := os.WriteFile(homebrewPath, []byte(updated), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, records string
		want          advisory.Mapping
	}{
		{"new release", osv, advisory.Mapping{Status: advisory.MappingMapped, Identity: advisory.PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "espeak-ng", Version: "1.53.0"}}},
		{"withdrawn evidence", strings.Replace(osv, `"OSV-FIXTURE-VERIFIED","affected"`, `"OSV-FIXTURE-VERIFIED","withdrawn":"2024-01-02T00:00:00Z","affected"`, 1), advisory.Mapping{Status: advisory.MappingUnmapped}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(osvPath, []byte(tc.records), 0600); err != nil {
				t.Fatal(err)
			}
			var recapture bytes.Buffer
			if err := run(append(args, "-prior", priorPath, "-homebrew-fetched-at", "2024-01-02T00:00:00Z"), &recapture, &bytes.Buffer{}); err != nil {
				t.Fatal(err)
			}
			catalogue, err := advisory.LoadReviewedCatalogue(recapture.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			mapper, err := advisory.NewCatalogueMapper(catalogue)
			if err != nil {
				t.Fatal(err)
			}
			got := mapper.Map(advisory.HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "espeak-ng", Version: "1.53.0_1"})
			if got.Status != tc.want.Status || got.Identity != tc.want.Identity {
				t.Fatalf("recaptured espeak-ng mapping = %s, want %s (upstream identity: %+v)", got.Status, tc.want.Status, got.Identity)
			}
		})
	}
}

func TestRunLeavesExistingOutputIntactOnFailure(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "catalogue.json")
	original := []byte("existing catalogue")
	if err := os.WriteFile(output, original, 0600); err != nil {
		t.Fatal(err)
	}
	args := append(fixtureArgs(output), "-prior", filepath.Join(dir, "missing"))
	if err := run(args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected prior read error")
	}
	raw, err := os.ReadFile(output) // #nosec G304 -- output is a file in this test's own t.TempDir.
	if err != nil || !bytes.Equal(raw, original) {
		t.Fatalf("output changed: %q, %v", raw, err)
	}
}

func TestRunRejectsTrailingArguments(t *testing.T) {
	output := filepath.Join(t.TempDir(), "catalogue.json")
	err := run([]string{"-homebrew", "../../internal/advisory/testdata/homebrew-formulae.json", "-osv", "../../internal/advisory/testdata/osv-export.json", "-output", output, "-osv-generation", "fixture", "-generated-at", "2024-01-01T00:00:00Z", "stray"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || err.Error() != "unexpected arguments" {
		t.Fatalf("got %v, want unexpected arguments", err)
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("output exists or stat failed: %v", err)
	}
}
