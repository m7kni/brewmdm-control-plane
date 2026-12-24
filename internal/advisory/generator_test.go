package advisory

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var generatorTestTime = time.Date(2026, time.August, 28, 0, 0, 0, 0, time.UTC)

func TestNormalizeRepositoryURLIsConservativeAndStable(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want string
	}{
		{name: "https", url: "https://github.com/curl/curl", want: "https://github.com/curl/curl"},
		{name: "http and git suffix", url: "http://github.com/curl/curl.git/", want: "https://github.com/curl/curl"},
		{name: "www github", url: "https://www.github.com/curl/curl", want: "https://github.com/curl/curl"},
		{name: "query rejected", url: "https://github.com/curl/curl?source=homepage"},
		{name: "subpath rejected", url: "https://github.com/curl/curl/issues"},
		{name: "credentials rejected", url: "https://user:pass@github.com/curl/curl"}, // #nosec G101 -- deliberate malformed URL test input.
		{name: "local host rejected", url: "https://localhost/curl/curl"},
		{name: "fork remains distinct", url: "https://github.com/other/curl", want: "https://github.com/other/curl"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := NormalizeRepositoryURL(test.url); got != test.want {
				t.Fatalf("NormalizeRepositoryURL(%q) = %q, want %q", test.url, got, test.want)
			}
		})
	}
}

func TestGenerateCandidatesClassifiesCoreFormulaeAndRetainsEvidence(t *testing.T) {
	homebrew := `[
  {"name":"curl","homepage":"https://github.com/curl/curl","aliases":["curl-old"],"versioned_formulae":["curl@7"]},
  {"name":"openssl","homepage":"https://github.com/openssl/openssl","oldnames":["openssl@1.1"]},
  {"name":"openssl@3","homepage":"https://github.com/openssl/openssl"},
  {"name":"token-only","aliases":["token-alias"]},
  {"name":"custom","tap":"acme/tools","homepage":"https://github.com/acme/custom"}
]`
	osv := `[
  {"id":"OSV-CURL","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"curl"}}],"references":[{"type":"PACKAGE","url":"https://github.com/curl/curl.git"}]},
  {"id":"OSV-OPENSSL","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"openssl"}}],"references":[{"type":"PACKAGE","url":"https://github.com/openssl/openssl"}]},
  {"id":"OSV-TOKEN","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"token-only"}}],"references":[]}
]`
	result := generateFromJSON(t, homebrew, osv)
	if len(result.Catalogue.Rows) != 4 {
		t.Fatalf("rows = %d, want four core formulae", len(result.Catalogue.Rows))
	}
	curl := rowFor(t, result.Catalogue, "curl")
	if curl.CandidateStatus != CandidateUnique || curl.Disposition != CatalogueDispositionPending || curl.Coordinate.Name != "curl" {
		t.Fatalf("curl row = %#v", curl)
	}
	if !hasEvidence(curl, "homebrew.alias", "curl-old") || !hasEvidence(curl, "homebrew.versioned_formula", "curl@7") || !hasEvidence(curl, "osv.reference.PACKAGE", "https://github.com/curl/curl.git") {
		t.Fatalf("curl evidence = %#v", curl.Evidence)
	}
	openssl := rowFor(t, result.Catalogue, "openssl")
	if openssl.CandidateStatus != CandidateUnique || openssl.Coordinate.Name != "openssl" || !hasEvidence(openssl, "homebrew.oldname", "openssl@1.1") {
		t.Fatalf("openssl row = %#v", openssl)
	}
	versioned := rowFor(t, result.Catalogue, "openssl@3")
	if versioned.CandidateStatus != CandidateUnique || versioned.Coordinate.Name != "openssl" {
		t.Fatalf("versioned formula row = %#v", versioned)
	}
	tokenOnly := rowFor(t, result.Catalogue, "token-only")
	if tokenOnly.CandidateStatus != CandidateNoCandidate || tokenOnly.Disposition != CatalogueDispositionPending || tokenOnly.Coordinate.Ecosystem != "" {
		t.Fatalf("token-only row = %#v", tokenOnly)
	}
	for _, row := range result.Catalogue.Rows {
		if row.Formula.Tap != "homebrew/core" || row.Formula.Kind != "formula" {
			t.Fatalf("unexpected row identity = %#v", row.Formula)
		}
	}
}

func TestGenerateCandidatesScopesOSVRangeReposToAffectedPackages(t *testing.T) {
	homebrew := `[
  {"name":"first","repository":"https://forge.example/demo/first"},
  {"name":"second","repository":"https://forge.example/demo/second"},
  {"name":"reference-only","repository":"https://forge.example/demo/notes"}
]`
	osv := `[{
  "id":"OSV-FIXTURE-SCOPED",
  "affected":[
    {"package":{"ecosystem":"PyPI","name":"first-package"},"ranges":[{"type":"GIT","repo":"http://forge.example/demo/first.git/"}]},
    {"package":{"ecosystem":"Go","name":"second-package"},"ranges":[{"type":"GIT","repo":"https://forge.example/demo/second"}]},
    {"package":{"ecosystem":"PyPI","name":"unrelated-package"}}
  ],
  "references":[{"type":"PACKAGE","url":"https://forge.example/demo/first"},{"url":"https://forge.example/demo/notes"}]
}]`
	result := generateFromJSON(t, homebrew, osv)
	for _, test := range []struct {
		token, ecosystem, name, rawURL string
	}{
		{"first", "PyPI", "first-package", "http://forge.example/demo/first.git/"},
		{"second", "Go", "second-package", "https://forge.example/demo/second"},
	} {
		row := rowFor(t, result.Catalogue, test.token)
		wantCoordinate := CatalogueCoordinate{Type: CatalogueCoordinatePackage, Ecosystem: test.ecosystem, Name: test.name}
		if row.CandidateStatus != CandidateUnique || row.Disposition != CatalogueDispositionPending || row.Coordinate != wantCoordinate {
			t.Fatalf("%s row = %#v, want unique pending candidate with coordinate %#v", test.token, row, wantCoordinate)
		}
		wantEvidence := CatalogueEvidence{
			SourceField: "osv.affected.ranges.repo", RawURL: test.rawURL,
			NormalizedRepository: "https://forge.example/demo/" + test.token, UpstreamRecord: "OSV-FIXTURE-SCOPED",
		}
		if len(row.Evidence) != 2 || row.Evidence[1] != wantEvidence {
			t.Fatalf("%s evidence = %#v, want formula repository and %#v", test.token, row.Evidence, wantEvidence)
		}
	}
	unmatched := rowFor(t, result.Catalogue, "reference-only")
	if unmatched.CandidateStatus != CandidateNoCandidate || unmatched.Disposition != CatalogueDispositionPending {
		t.Fatalf("reference-only row = %#v, want no candidate from advisory-wide references", unmatched)
	}
}

func TestGenerateCandidatesRejectsUnusableOSVRangeRepos(t *testing.T) {
	const repo = "https://forge.example/demo/tool"
	homebrew := `[{"name":"tool","repository":"` + repo + `"}]`
	packageFields := `"package":{"ecosystem":"PyPI","name":"tool-package"}`
	for _, test := range []struct {
		name, affected, reference string
		want                      CandidateStatus
	}{
		{"missing repo", `[{` + packageFields + `,"ranges":[{"type":"GIT"}]}]`, "", CandidateNoCandidate},
		{"invalid repo", `[{` + packageFields + `,"ranges":[{"type":"GIT","repo":"` + repo + `/issues"}]}]`, "", CandidateNoCandidate},
		{"non-Git range", `[{` + packageFields + `,"ranges":[{"type":"SEMVER","repo":"` + repo + `"}]}]`, "", CandidateNoCandidate},
		{"invalid range keeps reference fallback", `[{` + packageFields + `,"ranges":[{"type":"GIT","repo":"not-a-url"}]}]`, repo, CandidateUnique},
		{"no package cannot borrow sibling", `[{"ranges":[{"type":"GIT","repo":"` + repo + `"}]},{` + packageFields + `}]`, repo, CandidateNoCandidate},
	} {
		t.Run(test.name, func(t *testing.T) {
			osv := `[{"id":"OSV-FIXTURE-UNUSABLE","affected":` + test.affected + `,"references":[{"url":"` + test.reference + `"}]}]`
			row := rowFor(t, generateFromJSON(t, homebrew, osv).Catalogue, "tool")
			if row.CandidateStatus != test.want || row.Disposition != CatalogueDispositionPending {
				t.Fatalf("row = %#v, want %s pending", row, test.want)
			}
			if test.want == CandidateUnique {
				wantCoordinate := CatalogueCoordinate{Type: CatalogueCoordinatePackage, Ecosystem: "PyPI", Name: "tool-package"}
				if row.Coordinate != wantCoordinate || len(row.Evidence) != 2 || !hasEvidence(row, "osv.reference", repo) {
					t.Fatalf("legacy row = %#v, want %#v supported by a reference", row, wantCoordinate)
				}
			} else if len(row.Evidence) != 1 {
				t.Fatalf("evidence = %#v, want only the formula repository", row.Evidence)
			}
		})
	}
}

func TestGenerateCandidatesDeduplicatesAndSortsAmbiguousOSVRangeEvidence(t *testing.T) {
	const repo = "https://forge.example/demo/shared"
	homebrew := `[{"name":"shared","repository":"` + repo + `"}]`
	osv := `[
  {"id":"OSV-FIXTURE-SHARED","affected":[
    {"package":{"ecosystem":"PyPI","name":"shared-a"},"ranges":[{"type":"GIT","repo":"` + repo + `"},{"type":"GIT","repo":"` + repo + `"}]},
    {"package":{"ecosystem":"Go","name":"shared-b"},"ranges":[{"type":"GIT","repo":"http://forge.example/demo/shared.git"}]}
  ]}
]`
	row := rowFor(t, generateFromJSON(t, homebrew, osv).Catalogue, "shared")
	if row.CandidateStatus != CandidateAmbiguous || row.Disposition != CatalogueDispositionAmbiguous || row.Coordinate != (CatalogueCoordinate{Type: CatalogueCoordinatePackage}) {
		t.Fatalf("row = %#v, want ambiguous without a selected package", row)
	}
	if len(row.Evidence) != 3 {
		t.Fatalf("evidence = %#v, want formula repository and two distinct range URLs", row.Evidence)
	}
	for index, rawURL := range []string{"http://forge.example/demo/shared.git", repo} {
		want := CatalogueEvidence{SourceField: "osv.affected.ranges.repo", RawURL: rawURL, NormalizedRepository: repo, UpstreamRecord: "OSV-FIXTURE-SHARED"}
		if row.Evidence[index+1] != want {
			t.Fatalf("evidence at %d = %#v, want %#v", index+1, row.Evidence[index+1], want)
		}
	}
}

func TestGenerateCandidatesStalesPriorApprovalWhenOSVRangeEvidenceReplacesReference(t *testing.T) {
	const repo = "https://forge.example/demo/tool"
	homebrew := `[{"name":"tool","repository":"` + repo + `"}]`
	const pkg = `"package":{"ecosystem":"Go","name":"tool-package"}`
	legacy := `[{"id":"OSV-FIXTURE-REVIEW","affected":[{` + pkg + `}],"references":[{"url":"` + repo + `"}]}]`
	prior := generateFromJSON(t, homebrew, legacy).Catalogue
	reviewedAt := generatorTestTime
	prior.Rows[0].Disposition = CatalogueDispositionApproved
	prior.Rows[0].Reviewer = "fixture-reviewer"
	prior.Rows[0].ReviewedAt = &reviewedAt
	prior.Rows[0].Rationale = "reviewed legacy evidence"
	current := `[{"id":"OSV-FIXTURE-REVIEW","affected":[{` + pkg + `,"ranges":[{"type":"GIT","repo":"` + repo + `"},{"type":"GIT","repo":"` + repo + `.git"}]}],"references":[{"url":"` + repo + `"}]}]`
	result := generateWithPrior(t, homebrew, current, &prior)
	row := rowFor(t, result.Catalogue, "tool")
	if row.CandidateStatus != CandidateUnique || row.Coordinate != prior.Rows[0].Coordinate || row.Disposition != CatalogueDispositionStale || row.Reviewer != "" || row.ReviewedAt != nil {
		t.Fatalf("row = %#v, want same package with stale approval and cleared review metadata", row)
	}
	if !hasEvidence(row, "osv.affected.ranges.repo", repo) {
		t.Fatalf("evidence = %#v, want OSV range provenance", row.Evidence)
	}
}

func TestGenerateCandidatesKeepsConflictingHomebrewRepositoriesAmbiguous(t *testing.T) {
	homebrew := `[{"name":"conflict","homepage":"https://github.com/acme/first","urls":{"stable":{"url":"https://github.com/acme/second/archive/v1.tar.gz"},"head":{"url":"https://github.com/acme/second"}}}]`
	osv := `[{"id":"OSV-FIRST","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"first"}}],"references":[{"url":"https://github.com/acme/first"}]},{"id":"OSV-SECOND","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"second"}}],"references":[{"url":"https://github.com/acme/second"}]}]`
	row := rowFor(t, generateFromJSON(t, homebrew, osv).Catalogue, "conflict")
	if row.CandidateStatus != CandidateAmbiguous || row.Disposition != CatalogueDispositionAmbiguous || row.Coordinate.Name != "" {
		t.Fatalf("conflicting row = %#v", row)
	}
	if !hasEvidence(row, "homebrew.homepage", "https://github.com/acme/first") || !hasEvidence(row, "homebrew.urls.head.url", "https://github.com/acme/second") {
		t.Fatalf("conflicting evidence = %#v", row.Evidence)
	}
}

func TestGenerateCandidatesMarksAmbiguousOSVCoordinates(t *testing.T) {
	homebrew := `[{"name":"shared","homepage":"https://github.com/acme/shared"}]`
	osv := `[{"id":"OSV-A","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"shared-a"}}],"references":[{"url":"https://github.com/acme/shared"}]},{"id":"OSV-B","affected":[{"package":{"ecosystem":"PyPI","name":"shared-b"}}],"references":[{"url":"https://github.com/acme/shared.git"}]}]`
	row := rowFor(t, generateFromJSON(t, homebrew, osv).Catalogue, "shared")
	if row.CandidateStatus != CandidateAmbiguous || row.Disposition != CatalogueDispositionAmbiguous || len(row.Evidence) != 3 {
		t.Fatalf("ambiguous OSV row = %#v", row)
	}
}

func TestGenerateCandidatesDetectsInputDriftAndDisablesPriorApproval(t *testing.T) {
	first := generateFromJSON(t, `[{"name":"curl","homepage":"https://github.com/curl/curl"}]`, `[{"id":"OSV-CURL","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"curl"}}],"references":[{"url":"https://github.com/curl/curl"}]}]`)
	prior := first.Catalogue
	reviewedAt := generatorTestTime
	prior.Rows[0].Disposition = CatalogueDispositionApproved
	prior.Rows[0].Reviewer = "reviewer"
	prior.Rows[0].ReviewedAt = &reviewedAt
	prior.Rows[0].Rationale = "reviewed exact upstream"
	if err := ValidateCatalogue(prior); err != nil {
		t.Fatal(err)
	}
	second := generateWithPrior(t, `[{"name":"curl","homepage":"https://github.com/curl/curl"}]`, `[{"id":"OSV-CURL","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"curl-renamed"}}],"references":[{"url":"https://github.com/curl/curl"}]}]`, &prior)
	row := rowFor(t, second.Catalogue, "curl")
	if row.Disposition != CatalogueDispositionStale || row.Reviewer != "" || row.ReviewedAt != nil || row.Coordinate.Name != "curl-renamed" {
		t.Fatalf("drifted row = %#v", row)
	}
	if len(second.Drifts) == 0 {
		t.Fatalf("drifts = %#v", second.Drifts)
	}
	var formulaDrift bool
	for _, drift := range second.Drifts {
		if drift.Formula.Token == "curl" {
			formulaDrift = true
		}
	}
	if !formulaDrift {
		t.Fatalf("drifts = %#v, want curl evidence drift", second.Drifts)
	}
}

func TestParseSnapshotsHashesBeforeParsing(t *testing.T) {
	badHomebrew := []byte(`[`)
	homebrew, err := ParseHomebrewSnapshot(badHomebrew, SnapshotMetadata{FetchedAt: generatorTestTime})
	if err == nil {
		t.Fatal("ParseHomebrewSnapshot() error = nil, want malformed input error")
	}
	if homebrew.Snapshot.SHA256 != SHA256Digest(badHomebrew) {
		t.Fatalf("Homebrew digest = %q, want digest of raw bytes", homebrew.Snapshot.SHA256)
	}
	badOSV := []byte(`{"id":`)
	osv, err := ParseOSVSnapshot(badOSV, SnapshotMetadata{Generation: "generation-1"})
	if err == nil {
		t.Fatal("ParseOSVSnapshot() error = nil, want malformed input error")
	}
	if osv.Snapshot.SHA256 != SHA256Digest(badOSV) {
		t.Fatalf("OSV digest = %q, want digest of raw bytes", osv.Snapshot.SHA256)
	}
}

func TestGeneratedCatalogueIsDeterministicAndContainsNoEndpointIdentifiers(t *testing.T) {
	homebrew := `[{"name":"curl","homepage":"https://github.com/curl/curl","deviceId":"device-secret","fleetId":"fleet-secret"}]`
	osv := `[{"id":"OSV-CURL","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"curl"}}],"references":[{"url":"https://github.com/curl/curl"}]}]`
	first := generateFromJSON(t, homebrew, osv)
	second := generateFromJSON(t, homebrew, osv)
	firstBytes, err := MarshalCatalogue(first.Catalogue)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := MarshalCatalogue(second.Catalogue)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBytes, secondBytes) {
		t.Fatalf("catalogue output is not deterministic:\n%s\n%s", firstBytes, secondBytes)
	}
	output := strings.ToLower(string(firstBytes))
	if strings.Contains(output, "deviceid") || strings.Contains(output, "fleetid") || strings.Contains(output, "device-secret") || strings.Contains(output, "fleet-secret") {
		t.Fatalf("catalogue leaked endpoint identifiers: %s", output)
	}
}

func TestParseOSVSnapshotAcceptsExportEnvelopeAndJSONLines(t *testing.T) {
	jsonl := "{\"id\":\"OSV-B\",\"affected\":[],\"references\":[]}\n{\"id\":\"OSV-A\",\"affected\":[],\"references\":[]}\n"
	input, err := ParseOSVSnapshot([]byte(jsonl), SnapshotMetadata{Generation: "generation-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(input.Advisories) != 2 || input.Advisories[0].ID != "OSV-A" || input.Advisories[1].ID != "OSV-B" {
		t.Fatalf("advisories = %#v", input.Advisories)
	}
	envelope := `{"vulnerabilities":[{"id":"OSV-ONE","affected":[],"references":[]}]}`
	if parsed, err := ParseOSVSnapshot([]byte(envelope), SnapshotMetadata{Generation: "generation-1"}); err != nil || len(parsed.Advisories) != 1 || parsed.Advisories[0].ID != "OSV-ONE" {
		t.Fatalf("envelope parse = %#v, %v", parsed, err)
	}
}

func generateFromJSON(t *testing.T, homebrew, osv string) GenerationResult {
	t.Helper()
	homebrewInput, err := ParseHomebrewSnapshot([]byte(homebrew), SnapshotMetadata{FetchedAt: generatorTestTime, TapGitHead: "homebrew-head"})
	if err != nil {
		t.Fatal(err)
	}
	osvInput, err := ParseOSVSnapshot([]byte(osv), SnapshotMetadata{FetchedAt: generatorTestTime, Generation: "osv-generation"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := GenerateCandidates(GenerateOptions{Homebrew: homebrewInput, OSV: osvInput, Version: "test-v1", GeneratedAt: generatorTestTime})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func generateWithPrior(t *testing.T, homebrew, osv string, prior *Catalogue) GenerationResult {
	t.Helper()
	homebrewInput, err := ParseHomebrewSnapshot([]byte(homebrew), SnapshotMetadata{FetchedAt: generatorTestTime, TapGitHead: "homebrew-head"})
	if err != nil {
		t.Fatal(err)
	}
	osvInput, err := ParseOSVSnapshot([]byte(osv), SnapshotMetadata{FetchedAt: generatorTestTime, Generation: "osv-generation"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := GenerateCandidates(GenerateOptions{Homebrew: homebrewInput, OSV: osvInput, Version: "test-v2", GeneratedAt: generatorTestTime, Prior: prior})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func rowFor(t *testing.T, catalogue Catalogue, token string) CatalogueRow {
	t.Helper()
	for _, row := range catalogue.Rows {
		if row.Formula.Token == token {
			return row
		}
	}
	t.Fatalf("catalogue has no row for %q", token)
	return CatalogueRow{}
}

func hasEvidence(row CatalogueRow, sourceField, value string) bool {
	for _, evidence := range row.Evidence {
		if evidence.SourceField == sourceField && (evidence.Value == value || evidence.RawURL == value) {
			return true
		}
	}
	return false
}

func TestCatalogueJSONDoesNotExposeGeneratorOnlyFields(t *testing.T) {
	result := generateFromJSON(t, `[{"name":"curl","homepage":"https://github.com/curl/curl"}]`, `[{"id":"OSV-CURL","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"curl"}}],"references":[{"url":"https://github.com/curl/curl"}]}]`)
	encoded, err := json.Marshal(result.Catalogue)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "drifts") || strings.Contains(string(encoded), "device") || strings.Contains(string(encoded), "fleet") {
		t.Fatalf("generator-only or endpoint fields leaked: %s", encoded)
	}
}
