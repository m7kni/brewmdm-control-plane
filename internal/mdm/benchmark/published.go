package benchmark

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
)

// The shipped releases. Each is a projected candidate and BrewMDM's review of
// it, with no upstream text.
//
//go:embed published/*.json
var publishedFiles embed.FS

// ReviewFormat is the encoding of a shipped review.
const ReviewFormat = "brewmdm.macos-security-benchmark.review.v1"

// Release is one benchmark revision BrewMDM ships, with BrewMDM's own name for
// it.
type Release struct {
	Title    string
	Revision Revision
}

// RefusedRelease is a shipped release that no longer imports, with the one
// fixed refusal code that says why. It carries nothing of the release's rules.
type RefusedRelease struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

// Refusal codes of a shipped release beyond an import's own.
const (
	RefusedReleaseUnreadable = "release-unreadable"
	RefusedReleaseOversized  = "release-oversized"
)

// publishedNames lists the shipped releases in catalogue order, with the
// existing default first. Never edit a release in place: a changed mapping
// needs a new review and revision.
var publishedNames = []string{
	"800-53r5_moderate_macos_27.0",
	"800-171_macos_27.0",
	"disa_stig_macos_27.0",
}

type reviewDocument struct {
	Format        string           `json:"format"`
	Title         string           `json:"title"`
	Scope         Scope            `json:"scope"`
	AppleRevision string           `json:"appleRevision"`
	Revision      string           `json:"revision"`
	Rules         []reviewedRecord `json:"rules"`
}

type reviewedRecord struct {
	ID            string          `json:"id"`
	Path          string          `json:"path"`
	Blob          string          `json:"blob"`
	Check         bool            `json:"check"`
	Disposition   Disposition     `json:"disposition"`
	Configuration *Configuration  `json:"configuration"`
	Posture       *PostureBinding `json:"posture"`
	Missing       string          `json:"missing"`
}

// decodeReview reads a shipped review with the same strictness as a candidate.
func decodeReview(raw []byte) (string, Review, error) {
	if duplicateKeys(raw) {
		return "", Review{}, refuse(RefusedReviewInvalid)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document reviewDocument
	if decoder.Decode(&document) != nil || document.Format != ReviewFormat || document.Title == "" {
		return "", Review{}, refuse(RefusedReviewInvalid)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return "", Review{}, refuse(RefusedReviewInvalid)
	}
	review := Review{Scope: document.Scope, AppleRevision: document.AppleRevision, Revision: document.Revision, Rules: make([]ReviewedRule, 0, len(document.Rules))}
	for _, rule := range document.Rules {
		review.Rules = append(review.Rules, ReviewedRule(rule))
	}
	return document.Title, review, nil
}

// Published imports the shipped releases against what the product validates
// now. A release that no longer holds, for example after an Apple schema or
// posture policy change that no review has accepted, is refused on its own with
// its code and is not offered; it never stops the server or another release.
// That every shipped release still holds is a test, not a start-up condition.
func Published() ([]Release, []RefusedRelease) { return loadReleases(publishedFiles, publishedNames) }

func loadReleases(files fs.FS, names []string) ([]Release, []RefusedRelease) {
	releases, refused := make([]Release, 0, len(names)), []RefusedRelease{}
	for _, name := range names {
		release, err := loadRelease(files, name)
		if err != nil {
			code := RefusedReleaseUnreadable
			var refusal *Refusal
			if errors.As(err, &refusal) {
				code = refusal.Code
			}
			refused = append(refused, RefusedRelease{Name: name, Code: code})
			continue
		}
		releases = append(releases, release)
	}
	return releases, refused
}

func loadRelease(files fs.FS, name string) (Release, error) {
	rawCandidate, err := fs.ReadFile(files, "published/"+name+".candidate.json")
	if err != nil {
		return Release{}, err
	}
	rawReview, err := fs.ReadFile(files, "published/"+name+".review.json")
	if err != nil {
		return Release{}, err
	}
	candidate, err := DecodeCandidate(rawCandidate)
	if err != nil {
		return Release{}, err
	}
	title, review, err := decodeReview(rawReview)
	if err != nil {
		return Release{}, err
	}
	revision, err := Import(candidate, review)
	if err != nil {
		return Release{}, err
	}
	return Release{Title: title, Revision: revision}, nil
}
