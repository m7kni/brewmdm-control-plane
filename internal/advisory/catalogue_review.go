package advisory

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const osvFormulaEcosystem = "OSS-Fuzz"

// reviewedComponents records which upstream distribution each reviewed
// formula builds. These bindings are evidence, not approvals. A shared repo,
// a matching token or a different release asset cannot establish a binding.
var reviewedComponents = map[string]formulaComponent{
	"espeak-ng": {project: "espeak-ng", repository: "https://github.com/espeak-ng/espeak-ng"},
	"libucl":    {project: "libucl", repository: "https://github.com/vstakhov/libucl"},
	"mruby":     {project: "mruby", repository: "https://github.com/mruby/mruby"},
	"opensc":    {project: "opensc", repository: "https://github.com/OpenSC/OpenSC", releaseAssetPrefix: "opensc-"},
	"radare2":   {project: "radare2", repository: "https://github.com/radareorg/radare2"},
}

type formulaComponent struct{ project, repository, releaseAssetPrefix string }

var archiveTag = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

// matchesArchive recognises the documented source distribution without
// comparing the archive tag to any Homebrew or advisory version.
func (component formulaComponent) matchesArchive(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "github.com" || parsed.User != nil || parsed.Opaque != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return false
	}
	path, ok := strings.CutPrefix("https://github.com"+parsed.Path, component.repository+"/")
	if !ok {
		return false
	}
	if component.releaseAssetPrefix != "" {
		path, ok := strings.CutPrefix(path, "releases/download/")
		tag, asset, hasAsset := strings.Cut(path, "/")
		return ok && hasAsset && archiveTag.MatchString(tag) && asset == component.releaseAssetPrefix+strings.TrimPrefix(tag, "v")+".tar.gz"
	}
	path, ok = strings.CutPrefix(path, "archive/refs/tags/")
	return ok && archiveTag.MatchString(sourceArchiveTag(path))
}

func sourceArchiveTag(filename string) string {
	for _, suffix := range []string{".tar.gz", ".tar.xz", ".tar.bz2", ".tgz", ".zip"} {
		if name, ok := strings.CutSuffix(filename, suffix); ok {
			return name
		}
	}
	return ""
}

// affectedPackageEvidence keeps the exact package and repository from one
// non-withdrawn affected entry together, bound to the source captures. It
// carries no affected release information.
func affectedPackageEvidence(c Catalogue, row CatalogueRow, stableURL string, entry CatalogueEvidence) CatalogueEvidence {
	homebrew, osv := c.HomebrewSnapshot, c.OSVSnapshot
	homebrew.FetchedAt, osv.FetchedAt = homebrew.FetchedAt.UTC(), osv.FetchedAt.UTC()
	raw, err := json.Marshal(struct {
		Homebrew, OSV                 SourceSnapshot
		Formula                       FormulaIdentity
		Package                       CatalogueCoordinate
		StableURL, Record, Repository string
	}{homebrew, osv, row.Formula, row.Coordinate, stableURL, entry.UpstreamRecord, entry.RawURL})
	if err != nil {
		return CatalogueEvidence{}
	}
	return CatalogueEvidence{SourceField: "osv.affected.package", UpstreamRecord: entry.UpstreamRecord,
		RawURL: entry.RawURL, NormalizedRepository: NormalizeRepositoryURL(entry.RawURL),
		Value: row.Coordinate.Ecosystem + ":" + row.Coordinate.Name + ":" + SHA256Digest(raw)}
}

func verifiedFormulaEvidence(c Catalogue, row CatalogueRow) bool {
	component, ok := reviewedComponents[row.Formula.Token]
	if !ok || row.Formula.Kind != "formula" || row.Formula.Tap != "homebrew/core" || row.Coordinate.Name != component.project ||
		row.CandidateStatus != CandidateUnique || row.Coordinate.Ecosystem != osvFormulaEcosystem {
		return false
	}
	var stableURL string
	for _, item := range row.Evidence {
		if strings.HasPrefix(item.SourceField, "homebrew.") {
			if other := NormalizeRepositoryURL(item.RawURL); other != "" && other != component.repository {
				return false
			}
		}
		if item.SourceField == "homebrew.urls.stable.url" {
			if !component.matchesArchive(item.RawURL) || stableURL != "" && item.RawURL != stableURL {
				return false
			}
			stableURL = item.RawURL
		}
	}
	if stableURL == "" {
		return false
	}
	found := false
	for _, item := range row.Evidence {
		if item.SourceField != "osv.affected.package" {
			continue
		}
		rangeRepo := CatalogueEvidence{SourceField: "osv.affected.ranges.repo", RawURL: item.RawURL, NormalizedRepository: component.repository, UpstreamRecord: item.UpstreamRecord}
		if found || item.UpstreamRecord == "" || item.NormalizedRepository != component.repository || !slices.Contains(row.Evidence, rangeRepo) ||
			item != affectedPackageEvidence(c, row, stableURL, rangeRepo) {
			return false
		}
		found = true
	}
	return found
}

func verifiedFormulaReview(c Catalogue, row CatalogueRow) bool {
	if row.ReviewedAt == nil {
		return false
	}
	// The original batch attribution belongs only to the pinned decisions,
	// never to a recapture. Other reviews can predate a new capture that
	// independently verifies the same package binding.
	if row.Reviewer == "codex-advisory-agent" && row.ReviewedAt.UTC().Format(time.RFC3339Nano) == "2026-12-16T00:28:51Z" {
		return false
	}
	return verifiedFormulaEvidence(c, row)
}

func validateFormulaApprovals(catalogue Catalogue) error {
	for index, row := range catalogue.Rows {
		if row.Disposition != CatalogueDispositionApproved || row.Formula.Kind != "formula" || row.Formula.Tap != "homebrew/core" {
			continue
		}
		if row.Coordinate.Ecosystem != osvFormulaEcosystem || (!verifiedFormulaReview(catalogue, row) && !retainedFormulaApproval(catalogue, row)) {
			return fmt.Errorf("catalogue row %d lacks verified, routable formula package evidence", index)
		}
	}
	return nil
}

// legacyFormulaDecisionDigests pins the 18 approved rows shipped in
// 2026-12-16.1 and their recorded source snapshots. Do not derive these hashes
// from the current embedded catalogue: new reviews must supply current evidence.
var legacyFormulaDecisionDigests = [...]string{
	"16ace8d6d6eac75dd9cd17d140aeed2f5f44656d5abfd69fcf05909bf7444dbb",
	"806e4313463717327214c14ded25180c8456a088d27a98aca31543255a0a60ae",
	"f900661c6ffc1b4cd0370681788aa8fee6f24fc8a03d76bae6123b3be44452bc",
	"57275c21ae6b9f48910dcfcc2aa7ad0ef7fc896e8ebe0b6fa9dc06db641d17c7",
	"f6ef4d5d3630c654be2d51b0d3efed428bafcfe542f23d2250134eebff77e1ad",
	"d58cc21de4a95ccacb165a57236077cc1c9a03a541eeed48d4f80fede794baaf",
	"85fe71e98c322d88ccecab88d134b61102d58c42189afe83cc8833e925f56007",
	"bd55ec0a4209224b856564cb0eed10e71763b91a02c9f5ab5dd08c88aa14cbcc",
	"f69f6e83c1e6a82fc7995645b104b125779e45b0c283d7318d9a52d4017c1456",
	"6c28a62adf81880199d73d8f35bb5d3828ec78cf2f55222b685a163d0f1cb5f1",
	"b4838f4c1b46caf27c61b6ff0caa0954d6ced3935533d60945226bb90bace19a",
	"831d97a10e8010213918b07d7c9b0dff5b7c9b1763c97a69f605feb5e97f404d",
	"50fd0a97a0715ec01d12abb4fe2bcb769bcc724bf75d1605508c85ab78e08253",
	"52ff484d2f187453269e394e76cc57869e6a82c14fdf1d5582a2fc8ab841780f",
	"faed1c0fcd25180a200f4c52ad965c2ef3204395370ce970f4c57c74aace0fc7",
	"8744ac4dab97acf6cc27817ef919fa103b5e34571c48c70b0b1d3b16fff80f30",
	"c408524d1aebf082a4150af68ba4ca6fc013d7cddc700e85d374139a1bdf2430",
	"91f937cc4b57107694b7eeca372c570d52c717ee59fd341aecd6483836d0b0d0",
}

func retainedFormulaApproval(catalogue Catalogue, row CatalogueRow) bool {
	catalogue.Rows = []CatalogueRow{row}
	canonical := CanonicalizeCatalogue(catalogue)
	decision := struct {
		HomebrewSnapshot SourceSnapshot `json:"homebrewSnapshot"`
		OSVSnapshot      SourceSnapshot `json:"osvSnapshot"`
		Review           CatalogueRow   `json:"review"`
	}{
		HomebrewSnapshot: canonical.HomebrewSnapshot,
		OSVSnapshot:      canonical.OSVSnapshot,
		Review:           canonical.Rows[0],
	}
	encoded, err := json.Marshal(decision)
	return err == nil && slices.Contains(legacyFormulaDecisionDigests[:], SHA256Digest(encoded))
}
