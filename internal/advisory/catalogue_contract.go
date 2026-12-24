package advisory

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
)

// CatalogueSchemaVersion identifies the wire shape shared by the offline
// candidate generator and the reviewed runtime catalogue.
const CatalogueSchemaVersion = "v1"

const (
	CatalogueCoordinatePackage = "package"

	CatalogueDispositionApproved  CatalogueDisposition = "approved"
	CatalogueDispositionRejected  CatalogueDisposition = "rejected"
	CatalogueDispositionAmbiguous CatalogueDisposition = "ambiguous"
	CatalogueDispositionPending   CatalogueDisposition = "pending"
	CatalogueDispositionStale     CatalogueDisposition = "stale"

	CandidateUnique      CandidateStatus = "unique"
	CandidateAmbiguous   CandidateStatus = "ambiguous"
	CandidateNoCandidate CandidateStatus = "no-candidate"
)

// Catalogue is the versioned, reviewable document exchanged between the
// offline generator and the runtime loader. Generated documents contain only
// package identities and public source evidence; they never contain an
// endpoint, device, or fleet identifier.
type Catalogue struct {
	SchemaVersion    string         `json:"schemaVersion"`
	Version          string         `json:"version"`
	GeneratedAt      time.Time      `json:"generatedAt"`
	HomebrewSnapshot SourceSnapshot `json:"homebrewSnapshot"`
	OSVSnapshot      SourceSnapshot `json:"osvSnapshot"`
	Rows             []CatalogueRow `json:"rows"`
}

// SourceSnapshot records provenance for the exact bytes parsed by the
// generator. SHA256 is calculated before decoding and is never copied from
// untrusted metadata in an input envelope.
type SourceSnapshot struct {
	SourceURL  string    `json:"sourceURL,omitempty"`
	FetchedAt  time.Time `json:"fetchedAt"`
	TapGitHead string    `json:"tapGitHead,omitempty"`
	Generation string    `json:"generation,omitempty"`
	SHA256     string    `json:"sha256"`
	FetchError string    `json:"fetchError,omitempty"`
}

// FormulaIdentity is the exact Homebrew package key. Aliases and versioned
// names are retained as evidence, never substituted into this key.
type FormulaIdentity struct {
	Kind  string `json:"kind"`
	Tap   string `json:"tap"`
	Token string `json:"token"`
}

// CatalogueCoordinate is deliberately closed to package coordinates for the
// first catalogue. Repository coordinates require the separate provider work.
type CatalogueCoordinate struct {
	Type       string `json:"type"`
	Ecosystem  string `json:"ecosystem,omitempty"`
	Name       string `json:"name,omitempty"`
	Repository string `json:"repository,omitempty"`
}

type CatalogueDisposition string

type CandidateStatus string

// CatalogueRow is also the generated candidate row. A row with pending,
// ambiguous, stale, or rejected disposition is inert and cannot be consumed
// as a runtime mapping.
type CatalogueRow struct {
	Formula         FormulaIdentity      `json:"formula"`
	Coordinate      CatalogueCoordinate  `json:"coordinate"`
	Disposition     CatalogueDisposition `json:"disposition"`
	CandidateStatus CandidateStatus      `json:"candidateStatus"`
	Evidence        []CatalogueEvidence  `json:"evidence"`
	Reviewer        string               `json:"reviewer"`
	ReviewedAt      *time.Time           `json:"reviewedAt"`
	Rationale       string               `json:"rationale"`
}

// CatalogueEvidence retains the source field and exact public value used for
// a candidate. Value is used for non-URL formula metadata such as aliases.
type CatalogueEvidence struct {
	SourceField          string `json:"sourceField"`
	Value                string `json:"value,omitempty"`
	RawURL               string `json:"rawURL,omitempty"`
	NormalizedRepository string `json:"normalizedRepository,omitempty"`
	UpstreamRecord       string `json:"upstreamRecord,omitempty"`
}

// SHA256Digest computes the lower-case digest used in source provenance.
func SHA256Digest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidateCatalogue checks the document-level invariants shared by generation
// and runtime loading. Runtime-specific approval checks are intentionally left
// to the loader so generated inert rows remain representable.
func ValidateCatalogue(catalogue Catalogue) error {
	if catalogue.SchemaVersion != CatalogueSchemaVersion {
		return fmt.Errorf("catalogue schema version %q is unsupported", catalogue.SchemaVersion)
	}
	if strings.TrimSpace(catalogue.Version) == "" {
		return errors.New("catalogue version is required")
	}
	if catalogue.GeneratedAt.IsZero() {
		return errors.New("catalogue generatedAt is required")
	}
	if err := validateSnapshot("homebrew", catalogue.HomebrewSnapshot, true); err != nil {
		return err
	}
	if err := validateSnapshot("OSV", catalogue.OSVSnapshot, false); err != nil {
		return err
	}
	seen := make(map[FormulaIdentity]struct{}, len(catalogue.Rows))
	for index, row := range catalogue.Rows {
		if row.Formula.Kind != "formula" && row.Formula.Kind != "cask" {
			return fmt.Errorf("catalogue row %d has unsupported formula kind %q", index, row.Formula.Kind)
		}
		if row.Formula.Tap == "" || row.Formula.Token == "" {
			return fmt.Errorf("catalogue row %d has incomplete formula identity", index)
		}
		if _, exists := seen[row.Formula]; exists {
			return fmt.Errorf("catalogue contains duplicate formula identity %s", formatFormulaIdentity(row.Formula))
		}
		seen[row.Formula] = struct{}{}
		if !validDisposition(row.Disposition) {
			return fmt.Errorf("catalogue row %d has unsupported disposition %q", index, row.Disposition)
		}
		if !validCandidateStatus(row.CandidateStatus) {
			return fmt.Errorf("catalogue row %d has unsupported candidate status %q", index, row.CandidateStatus)
		}
		if row.Coordinate.Type != CatalogueCoordinatePackage {
			return fmt.Errorf("catalogue row %d has unsupported coordinate type %q", index, row.Coordinate.Type)
		}
		if row.Coordinate.Repository != "" {
			return fmt.Errorf("catalogue row %d package coordinate has repository", index)
		}
		if row.CandidateStatus == CandidateUnique && (row.Coordinate.Ecosystem == "" || row.Coordinate.Name == "") {
			return fmt.Errorf("catalogue row %d unique candidate is incomplete", index)
		}
		if row.CandidateStatus != CandidateUnique && (row.Coordinate.Ecosystem != "" || row.Coordinate.Name != "") {
			return fmt.Errorf("catalogue row %d non-unique candidate has a coordinate", index)
		}
		if row.Disposition == CatalogueDispositionApproved && (row.Coordinate.Ecosystem == "" || row.Coordinate.Name == "") {
			return fmt.Errorf("catalogue row %d approved coordinate is incomplete", index)
		}
		if row.Disposition == CatalogueDispositionApproved && row.CandidateStatus != CandidateUnique {
			return fmt.Errorf("catalogue row %d approved candidate is not unique", index)
		}
		if row.Disposition == CatalogueDispositionApproved && (row.Reviewer == "" || row.ReviewedAt == nil || strings.TrimSpace(row.Rationale) == "") {
			return fmt.Errorf("catalogue row %d approved review metadata is incomplete", index)
		}
		if row.Disposition != CatalogueDispositionApproved && row.ReviewedAt != nil {
			return fmt.Errorf("catalogue row %d non-approved row has reviewedAt", index)
		}
		if err := validateEvidence(row.Evidence); err != nil {
			return fmt.Errorf("catalogue row %d evidence: %w", index, err)
		}
	}
	return nil
}

func validateSnapshot(name string, snapshot SourceSnapshot, homebrew bool) error {
	if snapshot.FetchedAt.IsZero() && snapshot.TapGitHead == "" && snapshot.Generation == "" {
		return fmt.Errorf("%s snapshot must record a timestamp or revision", name)
	}
	if !sha256Pattern.MatchString(snapshot.SHA256) {
		return fmt.Errorf("%s snapshot sha256 is invalid", name)
	}
	if homebrew && snapshot.Generation != "" {
		return fmt.Errorf("homebrew snapshot has OSV generation metadata")
	}
	if !homebrew && snapshot.TapGitHead != "" {
		return fmt.Errorf("OSV snapshot has Homebrew revision metadata")
	}
	return nil
}

func validDisposition(disposition CatalogueDisposition) bool {
	switch disposition {
	case CatalogueDispositionApproved, CatalogueDispositionRejected, CatalogueDispositionAmbiguous, CatalogueDispositionPending, CatalogueDispositionStale:
		return true
	default:
		return false
	}
}

func validCandidateStatus(status CandidateStatus) bool {
	switch status {
	case CandidateUnique, CandidateAmbiguous, CandidateNoCandidate:
		return true
	default:
		return false
	}
}

func validateEvidence(evidence []CatalogueEvidence) error {
	for index, item := range evidence {
		if strings.TrimSpace(item.SourceField) == "" {
			return fmt.Errorf("item %d sourceField is required", index)
		}
		if item.RawURL != "" {
			if item.NormalizedRepository == "" && item.UpstreamRecord != "" {
				return fmt.Errorf("item %d upstream URL has no normalized repository", index)
			}
			if item.NormalizedRepository != "" && item.UpstreamRecord == "" && strings.HasPrefix(item.SourceField, "osv.") {
				return fmt.Errorf("item %d OSV evidence has no upstream record", index)
			}
		}
	}
	return nil
}

func formatFormulaIdentity(identity FormulaIdentity) string {
	return identity.Kind + ":" + identity.Tap + "/" + identity.Token
}

// CanonicalizeCatalogue returns a copy with stable row and evidence ordering.
// It is used before marshaling so identical source bytes produce identical
// artifacts regardless of map iteration order.
func CanonicalizeCatalogue(catalogue Catalogue) Catalogue {
	canonical := catalogue
	canonical.GeneratedAt = canonical.GeneratedAt.UTC()
	canonical.HomebrewSnapshot.FetchedAt = canonical.HomebrewSnapshot.FetchedAt.UTC()
	canonical.OSVSnapshot.FetchedAt = canonical.OSVSnapshot.FetchedAt.UTC()
	canonical.Rows = append([]CatalogueRow(nil), catalogue.Rows...)
	sort.SliceStable(canonical.Rows, func(left, right int) bool {
		return formulaIdentityLess(canonical.Rows[left].Formula, canonical.Rows[right].Formula)
	})
	for index := range canonical.Rows {
		canonical.Rows[index].Evidence = append([]CatalogueEvidence(nil), canonical.Rows[index].Evidence...)
		sort.SliceStable(canonical.Rows[index].Evidence, func(left, right int) bool {
			return evidenceLess(canonical.Rows[index].Evidence[left], canonical.Rows[index].Evidence[right])
		})
	}
	return canonical
}

func formulaIdentityLess(left, right FormulaIdentity) bool {
	if left.Kind != right.Kind {
		return left.Kind < right.Kind
	}
	if left.Tap != right.Tap {
		return left.Tap < right.Tap
	}
	return left.Token < right.Token
}

func evidenceLess(left, right CatalogueEvidence) bool {
	leftKey := strings.Join([]string{left.SourceField, left.Value, left.NormalizedRepository, left.RawURL, left.UpstreamRecord}, "\x00")
	rightKey := strings.Join([]string{right.SourceField, right.Value, right.NormalizedRepository, right.RawURL, right.UpstreamRecord}, "\x00")
	return leftKey < rightKey
}

// MarshalCatalogue emits the canonical review artifact with a trailing
// newline, making it suitable for a checked-in JSON file and readable diffs.
func MarshalCatalogue(catalogue Catalogue) ([]byte, error) {
	canonical := CanonicalizeCatalogue(catalogue)
	if err := ValidateCatalogue(canonical); err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(canonical, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// ParseCatalogue strictly decodes the shared document shape. Unknown fields
// are rejected so a review cannot silently omit a newly required contract.
func ParseCatalogue(raw []byte) (Catalogue, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var catalogue Catalogue
	if err := decoder.Decode(&catalogue); err != nil {
		return Catalogue{}, fmt.Errorf("decode catalogue: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		return Catalogue{}, errors.New("decode catalogue: trailing JSON")
	} else if !errors.Is(err, io.EOF) {
		return Catalogue{}, fmt.Errorf("decode catalogue trailing data: %w", err)
	}
	if err := ValidateCatalogue(catalogue); err != nil {
		return Catalogue{}, err
	}
	return CanonicalizeCatalogue(catalogue), nil
}
