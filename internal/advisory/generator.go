package advisory

// This file contains the offline side of advisory identity discovery. It is
// intentionally independent of Mapper, Provider, the database, and the
// endpoint inventory. Its only inputs are captured public metadata snapshots;
// its output is the same inert catalogue document the runtime loader accepts.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	maximumSnapshotBytes  = 512 << 20
	maximumOSVRecordBytes = 16 << 20
)

// SnapshotMetadata is supplied by the capture process, not inferred from a
// device or fleet request. A timestamp or source revision is required for a
// reproducible catalogue.
type SnapshotMetadata struct {
	SourceURL  string
	FetchedAt  time.Time
	TapGitHead string
	Generation string
	FetchError string
}

// HomebrewInput is a parsed, captured Homebrew formula snapshot. Snapshot is
// populated with the digest of the exact raw bytes passed to
// ParseHomebrewSnapshot.
type HomebrewInput struct {
	Snapshot SourceSnapshot
	Formulae []HomebrewFormula
}

// OSVInput is a parsed, captured OSV export. Both a JSON export and an
// ecosystem all.zip export are accepted. Snapshot is populated with the
// digest of the exact raw bytes passed to ParseOSVSnapshot.
type OSVInput struct {
	Snapshot   SourceSnapshot
	Advisories []OSVAdvisory
}

// HomebrewFormula contains the fields used for identity discovery. The
// upstream API has many additional fields; unknown formula fields are
// intentionally ignored so an additive upstream API change does not make a
// previously captured snapshot unusable.
type HomebrewFormula struct {
	Kind              string       `json:"kind,omitempty"`
	Tap               string       `json:"tap,omitempty"`
	Token             string       `json:"token,omitempty"`
	Name              string       `json:"name,omitempty"`
	FullName          string       `json:"full_name,omitempty"`
	Aliases           []string     `json:"aliases,omitempty"`
	OldNames          []string     `json:"oldnames,omitempty"`
	VersionedFormulae []string     `json:"versioned_formulae,omitempty"`
	Homepage          string       `json:"homepage,omitempty"`
	Repository        string       `json:"repository,omitempty"`
	SourceURL         string       `json:"source_url,omitempty"`
	URLs              HomebrewURLs `json:"urls,omitempty"`
	TapGitHead        string       `json:"tap_git_head,omitempty"`
}

// HomebrewURLs models the URL fields from formula.json. Homebrew has emitted
// both objects and false/null for an unavailable head URL over time, so the
// URL value has a small tolerant decoder below.
type HomebrewURLs struct {
	Stable HomebrewURL `json:"stable"`
	Head   HomebrewURL `json:"head"`
}

type HomebrewURL struct {
	URL string `json:"url,omitempty"`
}

func (value *HomebrewURL) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("false")) {
		*value = HomebrewURL{}
		return nil
	}
	if len(trimmed) != 0 && trimmed[0] == '"' {
		var text string
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return err
		}
		value.URL = text
		return nil
	}
	var object struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(trimmed, &object); err != nil {
		return fmt.Errorf("decode Homebrew URL: %w", err)
	}
	value.URL = object.URL
	return nil
}

// OSVAdvisory is the subset of an OSV record needed to associate a public
// repository with an exact package coordinate.
type OSVAdvisory struct {
	ID         string         `json:"id"`
	Aliases    []string       `json:"aliases,omitempty"`
	Affected   []OSVAffected  `json:"affected,omitempty"`
	References []OSVReference `json:"references,omitempty"`
	Withdrawn  string         `json:"withdrawn,omitempty"`
}

type OSVAffected struct {
	Package OSVPackage `json:"package"`
	Ranges  []OSVRange `json:"ranges,omitempty"`
}

// OSVRange captures the repository identity of a range, not its version events.
type OSVRange struct {
	Type string `json:"type"`
	Repo string `json:"repo,omitempty"`
}

type OSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type OSVReference struct {
	Type string `json:"type,omitempty"`
	URL  string `json:"url"`
}

// GenerateOptions controls one deterministic catalogue generation pass.
// GeneratedAt is required (or derived from a source fetched-at timestamp) so
// running the same pass does not embed wall-clock time. Prior is optional; if
// present, verified approvals carry across captures of the same package.
// Other changed or disappeared rows become stale.
type GenerateOptions struct {
	Homebrew    HomebrewInput
	OSV         OSVInput
	Version     string
	GeneratedAt time.Time
	Prior       *Catalogue
}

// InputDrift identifies evidence that must be reviewed again. Formula is
// zero for a source-level digest change where the parsed candidate rows were
// unchanged (for example, JSON whitespace changed).
type InputDrift struct {
	Source             string
	Formula            FormulaIdentity
	Reason             string
	PreviousCandidate  CandidateStatus
	CurrentCandidate   CandidateStatus
	PreviousCoordinate CatalogueCoordinate
	CurrentCoordinate  CatalogueCoordinate
}

// GenerationResult keeps drift diagnostics out of the shared catalogue
// schema. The Catalogue itself remains the only review artifact.
type GenerationResult struct {
	Catalogue Catalogue
	Drifts    []InputDrift
}

// ReviewCounts reports current decisions without exposing package identities.
// UnverifiedUnique counts pending exact joins that have no promotion evidence.
func (result GenerationResult) ReviewCounts() (approved, pending, unverifiedUnique int) {
	for _, row := range result.Catalogue.Rows {
		switch row.Disposition {
		case CatalogueDispositionApproved:
			approved++
		case CatalogueDispositionPending:
			pending++
			if row.CandidateStatus == CandidateUnique && !verifiedFormulaEvidence(result.Catalogue, row) {
				unverifiedUnique++
			}
		}
	}
	return approved, pending, unverifiedUnique
}

// ParseHomebrewSnapshot hashes raw before parsing and accepts the official
// formula.json array, a {"formulae": [...]} capture envelope, or one formula
// object for small fixtures.
func ParseHomebrewSnapshot(raw []byte, metadata SnapshotMetadata) (HomebrewInput, error) {
	input := HomebrewInput{Snapshot: sourceSnapshot(metadata, SHA256Digest(raw))}
	if len(raw) > maximumSnapshotBytes {
		return input, fmt.Errorf("homebrew snapshot exceeds %d bytes", maximumSnapshotBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return input, errors.New("homebrew snapshot is empty")
	}
	var document json.RawMessage
	if err := decodeSingleJSON(raw, &document); err != nil {
		return input, fmt.Errorf("decode Homebrew snapshot: %w", err)
	}
	trimmed := bytes.TrimSpace(document)
	if len(trimmed) == 0 {
		return input, errors.New("homebrew snapshot is empty")
	}
	switch trimmed[0] {
	case '[':
		if err := decodeSingleJSON(trimmed, &input.Formulae); err != nil {
			return input, fmt.Errorf("decode Homebrew formulae: %w", err)
		}
	case '{':
		formulae, err := homebrewFormulaeObject(trimmed)
		if err != nil {
			return input, err
		}
		input.Formulae = formulae
	default:
		return input, errors.New("homebrew snapshot must be a JSON array or object")
	}
	if input.Snapshot.TapGitHead == "" {
		heads := make(map[string]struct{})
		for _, formula := range input.Formulae {
			if head := strings.TrimSpace(formula.TapGitHead); head != "" {
				heads[head] = struct{}{}
			}
		}
		if len(heads) == 1 {
			for head := range heads {
				input.Snapshot.TapGitHead = head
			}
		}
	}
	return input, nil
}

func homebrewFormulaeObject(raw []byte) ([]HomebrewFormula, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("decode Homebrew object: %w", err)
	}
	if _, hasFormulae := fields["formulae"]; hasFormulae {
		var formulae []HomebrewFormula
		if err := decodeSingleJSON(fields["formulae"], &formulae); err != nil {
			return nil, fmt.Errorf("decode Homebrew formulae: %w", err)
		}
		return formulae, nil
	}
	if _, hasFormulas := fields["formulas"]; hasFormulas {
		var formulae []HomebrewFormula
		if err := decodeSingleJSON(fields["formulas"], &formulae); err != nil {
			return nil, fmt.Errorf("decode Homebrew formulas: %w", err)
		}
		return formulae, nil
	}
	if _, hasPackages := fields["packages"]; hasPackages {
		var formulae []HomebrewFormula
		if err := decodeSingleJSON(fields["packages"], &formulae); err != nil {
			return nil, fmt.Errorf("decode Homebrew packages: %w", err)
		}
		return formulae, nil
	}
	if _, isFormula := fields["name"]; isFormula {
		var formula HomebrewFormula
		if err := decodeSingleJSON(raw, &formula); err != nil {
			return nil, fmt.Errorf("decode Homebrew formula: %w", err)
		}
		return []HomebrewFormula{formula}, nil
	}
	if _, isFormula := fields["full_name"]; isFormula {
		var formula HomebrewFormula
		if err := decodeSingleJSON(raw, &formula); err != nil {
			return nil, fmt.Errorf("decode Homebrew formula: %w", err)
		}
		return []HomebrewFormula{formula}, nil
	}
	return nil, errors.New("homebrew object has no formulae array or formula identity")
}

// ParseOSVSnapshot hashes raw before parsing and accepts a JSON array, a
// {"vulnerabilities": [...]} export, a single advisory, JSON lines, or the
// official ecosystem all.zip export.
func ParseOSVSnapshot(raw []byte, metadata SnapshotMetadata) (OSVInput, error) {
	input := OSVInput{Snapshot: sourceSnapshot(metadata, SHA256Digest(raw))}
	if len(raw) > maximumSnapshotBytes {
		return input, fmt.Errorf("OSV snapshot exceeds %d bytes", maximumSnapshotBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return input, errors.New("OSV snapshot is empty")
	}
	trimmed := bytes.TrimSpace(raw)
	if bytes.HasPrefix(trimmed, []byte("PK")) {
		advisories, err := parseOSVZip(raw)
		if err != nil {
			return input, err
		}
		input.Advisories = advisories
		return input, nil
	}
	advisories, err := parseOSVJSON(raw)
	if err != nil {
		return input, fmt.Errorf("decode OSV snapshot: %w", err)
	}
	input.Advisories = advisories
	return input, nil
}

func parseOSVJSON(raw []byte) ([]OSVAdvisory, error) {
	var document json.RawMessage
	if err := decodeSingleJSON(raw, &document); err == nil {
		return parseOSVDocument(document)
	}
	// Some captured exports are JSON lines rather than a zip or one JSON
	// document. Only fall back after the strict single-document attempt fails.
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var advisories []OSVAdvisory
	for {
		var record json.RawMessage
		err := decoder.Decode(&record)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		parsed, parseErr := parseOSVDocument(record)
		if parseErr != nil {
			return nil, parseErr
		}
		advisories = append(advisories, parsed...)
	}
	if len(advisories) == 0 {
		return nil, errors.New("OSV snapshot contains no advisory records")
	}
	return mergeOSVAdvisories(advisories), nil
}

func parseOSVDocument(raw []byte) ([]OSVAdvisory, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("OSV document is empty")
	}
	if trimmed[0] == '[' {
		var records []json.RawMessage
		if err := decodeSingleJSON(trimmed, &records); err != nil {
			return nil, err
		}
		return parseOSVRecords(records)
	}
	if trimmed[0] != '{' {
		return nil, errors.New("OSV document must be an object or array")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return nil, err
	}
	for _, key := range []string{"vulnerabilities", "advisories", "records"} {
		if records, ok := fields[key]; ok {
			var values []json.RawMessage
			if err := decodeSingleJSON(records, &values); err != nil {
				return nil, fmt.Errorf("decode OSV %s: %w", key, err)
			}
			return parseOSVRecords(values)
		}
	}
	if _, hasID := fields["id"]; hasID {
		var advisory OSVAdvisory
		if err := decodeSingleJSON(trimmed, &advisory); err != nil {
			return nil, err
		}
		if strings.TrimSpace(advisory.ID) == "" {
			return nil, errors.New("OSV advisory id is required")
		}
		return []OSVAdvisory{advisory}, nil
	}
	// A few mirrors expose an object keyed by advisory ID. Preserve stable
	// ordering while accepting that capture shape.
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var values []json.RawMessage
	for _, key := range keys {
		if len(bytes.TrimSpace(fields[key])) == 0 || bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null")) {
			continue
		}
		values = append(values, fields[key])
	}
	if len(values) != 0 {
		return parseOSVRecords(values)
	}
	return nil, errors.New("OSV document contains no advisory records")
}

func parseOSVRecords(records []json.RawMessage) ([]OSVAdvisory, error) {
	advisories := make([]OSVAdvisory, 0, len(records))
	for index, record := range records {
		if len(record) > maximumOSVRecordBytes {
			return nil, fmt.Errorf("OSV advisory %d exceeds %d bytes", index, maximumOSVRecordBytes)
		}
		var advisory OSVAdvisory
		if err := decodeSingleJSON(record, &advisory); err != nil {
			return nil, fmt.Errorf("decode OSV advisory %d: %w", index, err)
		}
		advisory.ID = strings.TrimSpace(advisory.ID)
		if advisory.ID == "" {
			return nil, fmt.Errorf("OSV advisory %d id is required", index)
		}
		advisories = append(advisories, advisory)
	}
	if len(advisories) == 0 {
		return nil, errors.New("OSV document contains no advisory records")
	}
	return mergeOSVAdvisories(advisories), nil
}

func parseOSVZip(raw []byte) ([]OSVAdvisory, error) {
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("open OSV export zip: %w", err)
	}
	files := append([]*zip.File(nil), archive.File...)
	sort.Slice(files, func(left, right int) bool { return files[left].Name < files[right].Name })
	var advisories []OSVAdvisory
	for _, file := range files {
		if file.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(file.Name), ".json") {
			continue
		}
		if file.UncompressedSize64 > maximumOSVRecordBytes {
			return nil, fmt.Errorf("OSV export entry %q exceeds %d bytes", file.Name, maximumOSVRecordBytes)
		}
		reader, openErr := file.Open()
		if openErr != nil {
			return nil, fmt.Errorf("open OSV export entry %q: %w", file.Name, openErr)
		}
		entry, readErr := io.ReadAll(io.LimitReader(reader, maximumOSVRecordBytes+1))
		_ = reader.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read OSV export entry %q: %w", file.Name, readErr)
		}
		if len(entry) > maximumOSVRecordBytes {
			return nil, fmt.Errorf("OSV export entry %q exceeds %d bytes", file.Name, maximumOSVRecordBytes)
		}
		parsed, parseErr := parseOSVJSON(entry)
		if parseErr != nil {
			// Export metadata files are not vulnerability records. They are
			// allowed, but every other malformed JSON entry is a hard error.
			base := strings.ToLower(file.Name[strings.LastIndex(file.Name, "/")+1:])
			if base == "metadata.json" || base == "index.json" || base == "ecosystems.json" {
				continue
			}
			return nil, fmt.Errorf("parse OSV export entry %q: %w", file.Name, parseErr)
		}
		advisories = append(advisories, parsed...)
	}
	if len(advisories) == 0 {
		return nil, errors.New("OSV export contains no advisory records")
	}
	return mergeOSVAdvisories(advisories), nil
}

func mergeOSVAdvisories(advisories []OSVAdvisory) []OSVAdvisory {
	byID := make(map[string]OSVAdvisory, len(advisories))
	for _, advisory := range advisories {
		current, exists := byID[advisory.ID]
		if !exists {
			byID[advisory.ID] = advisory
			continue
		}
		current.Aliases = append(current.Aliases, advisory.Aliases...)
		current.Affected = append(current.Affected, advisory.Affected...)
		current.References = append(current.References, advisory.References...)
		if current.Withdrawn == "" {
			current.Withdrawn = advisory.Withdrawn
		}
		byID[advisory.ID] = current
	}
	result := make([]OSVAdvisory, 0, len(byID))
	for _, advisory := range byID {
		advisory.Aliases = uniqueSorted(advisory.Aliases)
		result = append(result, advisory)
	}
	sort.Slice(result, func(left, right int) bool { return result[left].ID < result[right].ID })
	return result
}

func uniqueSorted(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			seen[value] = struct{}{}
		}
	}
	result := make([]string, 0, len(seen))
	for value := range seen {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

// NormalizeRepositoryURL returns the conservative repository identity used
// for joins. Only a public HTTP(S) URL with exactly owner/repository path
// segments is accepted; query strings, fragments, credentials, ports,
// mirrors, subpaths, and local hosts are rejected. An empty result is not a
// repository candidate.
func NormalizeRepositoryURL(raw string) string {
	normalized, ok := normalizeRepositoryURL(raw)
	if !ok {
		return ""
	}
	return normalized
}

func normalizeRepositoryURL(raw string) (string, bool) {
	if raw == "" || strings.ContainsAny(raw, "\\\x00\r\n\t") {
		return "", false
	}
	for _, character := range raw {
		if unicode.IsSpace(character) || character > unicode.MaxASCII {
			return "", false
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.Port() != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", false
	}
	if parsed.RawPath != "" {
		return "", false
	}
	host := parsed.Hostname()
	if host == "" || host != strings.ToLower(host) || strings.HasSuffix(host, ".") || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return "", false
	}
	if strings.HasPrefix(host, "www.") {
		switch host {
		case "www.github.com", "www.gitlab.com", "www.bitbucket.org":
			host = strings.TrimPrefix(host, "www.")
		}
	}
	path := parsed.Path
	if path == "" || !strings.HasPrefix(path, "/") || strings.Contains(path, "\\") {
		return "", false
	}
	path = strings.Trim(path, "/")
	segments := strings.Split(path, "/")
	if len(segments) != 2 || segments[0] == "" || segments[1] == "" || segments[0] == "." || segments[0] == ".." || segments[1] == "." || segments[1] == ".." {
		return "", false
	}
	repository := strings.TrimSuffix(segments[1], ".git")
	if repository == "" || repository == "." || repository == ".." {
		return "", false
	}
	// Stable Homebrew URLs commonly point at a two-segment download path
	// (for example /download/project-1.2.tar.gz). A downloadable artifact is
	// not repository identity evidence, even when it happens to have only two
	// path segments.
	lowerRepository := strings.ToLower(repository)
	for _, suffix := range []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tar", ".zip", ".whl", ".gem", ".dmg", ".pkg", ".deb", ".rpm"} {
		if strings.HasSuffix(lowerRepository, suffix) {
			return "", false
		}
	}
	return "https://" + host + "/" + segments[0] + "/" + repository, true
}

// GenerateCandidates builds the shared inert catalogue and reports source
// drift against an optional prior reviewed document.
func GenerateCandidates(options GenerateOptions) (GenerationResult, error) {
	if strings.TrimSpace(options.Version) == "" {
		return GenerationResult{}, errors.New("catalogue version is required")
	}
	if err := validateInput("Homebrew", options.Homebrew.Snapshot, true); err != nil {
		return GenerationResult{}, err
	}
	if err := validateInput("OSV", options.OSV.Snapshot, false); err != nil {
		return GenerationResult{}, err
	}
	if options.Prior != nil {
		if err := ValidateCatalogue(*options.Prior); err != nil {
			return GenerationResult{}, fmt.Errorf("prior catalogue is invalid: %w", err)
		}
	}
	generatedAt := options.GeneratedAt
	if generatedAt.IsZero() {
		generatedAt = options.Homebrew.Snapshot.FetchedAt
		if generatedAt.IsZero() || options.OSV.Snapshot.FetchedAt.After(generatedAt) {
			generatedAt = options.OSV.Snapshot.FetchedAt
		}
	}
	if generatedAt.IsZero() {
		return GenerationResult{}, errors.New("catalogue generatedAt is required")
	}

	formulae, err := coreFormulae(options.Homebrew.Formulae)
	if err != nil {
		return GenerationResult{}, err
	}
	catalogue := Catalogue{
		SchemaVersion:    CatalogueSchemaVersion,
		Version:          options.Version,
		GeneratedAt:      generatedAt.UTC(),
		HomebrewSnapshot: options.Homebrew.Snapshot,
		OSVSnapshot:      options.OSV.Snapshot,
		Rows:             make([]CatalogueRow, 0, len(formulae)),
	}
	index := buildOSVIndex(options.OSV.Advisories)
	for identity, records := range formulae {
		catalogue.Rows = append(catalogue.Rows, candidateRow(catalogue, identity, records, index))
	}
	result := GenerationResult{Catalogue: CanonicalizeCatalogue(catalogue)}
	if options.Prior != nil {
		result = applyPrior(result, *options.Prior)
	}
	if err := ValidateCatalogue(result.Catalogue); err != nil {
		return GenerationResult{}, err
	}
	return result, nil
}

// Generate is a short alias for callers writing maintenance tooling.
func Generate(options GenerateOptions) (GenerationResult, error) {
	return GenerateCandidates(options)
}

// GenerateCatalogue returns only the shared document when drift diagnostics
// are not needed by the caller.
func GenerateCatalogue(options GenerateOptions) (Catalogue, error) {
	result, err := GenerateCandidates(options)
	if err != nil {
		return Catalogue{}, err
	}
	return result.Catalogue, nil
}

func sourceSnapshot(metadata SnapshotMetadata, digest string) SourceSnapshot {
	return SourceSnapshot{
		SourceURL:  metadata.SourceURL,
		FetchedAt:  metadata.FetchedAt.UTC(),
		TapGitHead: metadata.TapGitHead,
		Generation: metadata.Generation,
		SHA256:     digest,
		FetchError: metadata.FetchError,
	}
}

func validateInput(name string, snapshot SourceSnapshot, homebrew bool) error {
	if err := validateSnapshot(name, snapshot, homebrew); err != nil {
		return err
	}
	return nil
}

func decodeSingleJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		return errors.New("trailing JSON")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func coreFormulae(formulae []HomebrewFormula) (map[FormulaIdentity][]HomebrewFormula, error) {
	result := make(map[FormulaIdentity][]HomebrewFormula)
	for index, formula := range formulae {
		identity, include, err := formulaIdentity(formula)
		if err != nil {
			return nil, fmt.Errorf("homebrew formula %d: %w", index, err)
		}
		if !include {
			continue
		}
		result[identity] = append(result[identity], formula)
	}
	return result, nil
}

func formulaIdentity(formula HomebrewFormula) (FormulaIdentity, bool, error) {
	kind := strings.TrimSpace(formula.Kind)
	if kind == "" {
		kind = "formula"
	}
	if kind != "formula" {
		return FormulaIdentity{}, false, nil
	}
	tap := strings.TrimSpace(formula.Tap)
	token := strings.TrimSpace(formula.Token)
	fullName := strings.TrimSpace(formula.FullName)
	if tap == "" && strings.Count(fullName, "/") >= 2 {
		parts := strings.Split(fullName, "/")
		tap = strings.Join(parts[:2], "/")
		if token == "" {
			token = strings.Join(parts[2:], "/")
		}
	}
	if tap == "" {
		tap = "homebrew/core"
	}
	if token == "" {
		token = strings.TrimSpace(formula.Name)
	}
	if token == "" && fullName != "" && !strings.Contains(fullName, "/") {
		token = fullName
	}
	if tap != "homebrew/core" {
		return FormulaIdentity{}, false, nil
	}
	if token == "" || strings.ContainsAny(token, "\r\n\t") || strings.Contains(token, "/") {
		return FormulaIdentity{}, false, errors.New("core formula has an invalid token")
	}
	return FormulaIdentity{Kind: "formula", Tap: tap, Token: token}, true, nil
}

type osvPackageKey struct{ repository, project string }

type osvIndex struct {
	Coordinates map[string]map[string]CatalogueCoordinate
	Evidence    map[string][]CatalogueEvidence
	Packages    map[osvPackageKey]CatalogueEvidence
}

func buildOSVIndex(advisories []OSVAdvisory) osvIndex {
	index := osvIndex{
		Coordinates: make(map[string]map[string]CatalogueCoordinate),
		Evidence:    make(map[string][]CatalogueEvidence),
		Packages:    make(map[osvPackageKey]CatalogueEvidence),
	}
	ordered := append([]OSVAdvisory(nil), advisories...)
	sort.SliceStable(ordered, func(left, right int) bool { return ordered[left].ID < ordered[right].ID })
	seenRangeEvidence := make(map[CatalogueEvidence]struct{})
	for _, advisory := range ordered {
		// Advisory-wide references cannot extend affected-entry evidence to other
		// packages. Keep the legacy reference join only for advisories without it.
		if index.addRangeRepos(advisory, seenRangeEvidence) {
			continue
		}
		for _, reference := range advisory.References {
			if strings.TrimSpace(reference.URL) == "" {
				continue
			}
			normalized, ok := normalizeRepositoryURL(reference.URL)
			if !ok {
				continue
			}
			sourceField := "osv.reference"
			if strings.TrimSpace(reference.Type) != "" {
				sourceField += "." + strings.TrimSpace(reference.Type)
			}
			evidence := CatalogueEvidence{SourceField: sourceField, RawURL: reference.URL, NormalizedRepository: normalized, UpstreamRecord: advisory.ID}
			index.Evidence[normalized] = append(index.Evidence[normalized], evidence)
			for _, affected := range advisory.Affected {
				index.addCoordinate(normalized, affected.Package)
			}
		}
	}
	for repository, evidence := range index.Evidence {
		index.Evidence[repository] = append([]CatalogueEvidence(nil), evidence...)
	}
	return index
}

func (index osvIndex) addRangeRepos(advisory OSVAdvisory, seen map[CatalogueEvidence]struct{}) bool {
	hasRangeRepo := false
	for _, affected := range advisory.Affected {
		for _, affectedRange := range affected.Ranges {
			if affectedRange.Type != "GIT" {
				continue
			}
			normalized, ok := normalizeRepositoryURL(affectedRange.Repo)
			if !ok {
				continue
			}
			// A valid repository with no package still cannot be assigned to a
			// sibling package via the reference fallback.
			hasRangeRepo = true
			if !index.addCoordinate(normalized, affected.Package) {
				continue
			}
			evidence := CatalogueEvidence{
				SourceField: "osv.affected.ranges.repo", RawURL: affectedRange.Repo,
				NormalizedRepository: normalized, UpstreamRecord: advisory.ID,
			}
			if _, exists := seen[evidence]; !exists {
				seen[evidence] = struct{}{}
				index.Evidence[normalized] = append(index.Evidence[normalized], evidence)
			}
			if advisory.Withdrawn == "" && affected.Package.Ecosystem == osvFormulaEcosystem {
				key := osvPackageKey{normalized, affected.Package.Name}
				if _, exists := index.Packages[key]; !exists {
					index.Packages[key] = evidence
				}
			}
		}
	}
	return hasRangeRepo
}

func (index osvIndex) addCoordinate(repository string, pkg OSVPackage) bool {
	ecosystem := strings.TrimSpace(pkg.Ecosystem)
	name := strings.TrimSpace(pkg.Name)
	if ecosystem == "" || name == "" {
		return false
	}
	if index.Coordinates[repository] == nil {
		index.Coordinates[repository] = make(map[string]CatalogueCoordinate)
	}
	key := ecosystem + "\x00" + name
	index.Coordinates[repository][key] = CatalogueCoordinate{Type: CatalogueCoordinatePackage, Ecosystem: ecosystem, Name: name}
	return true
}

func candidateRow(c Catalogue, identity FormulaIdentity, records []HomebrewFormula, index osvIndex) CatalogueRow {
	evidence := make([]CatalogueEvidence, 0)
	repositories := make(map[string]struct{})
	component, known := reviewedComponents[identity.Token]
	for _, record := range records {
		addFormulaURL(&evidence, repositories, "homebrew.homepage", record.Homepage)
		addFormulaURL(&evidence, repositories, "homebrew.repository", record.Repository)
		addFormulaURL(&evidence, repositories, "homebrew.source_url", record.SourceURL)
		addFormulaURL(&evidence, repositories, "homebrew.urls.stable.url", record.URLs.Stable.URL)
		addFormulaURL(&evidence, repositories, "homebrew.urls.head.url", record.URLs.Head.URL)
		if known && component.matchesArchive(record.URLs.Stable.URL) {
			repositories[component.repository] = struct{}{}
		}
		for _, alias := range record.Aliases {
			if strings.TrimSpace(alias) != "" {
				evidence = append(evidence, CatalogueEvidence{SourceField: "homebrew.alias", Value: alias})
			}
		}
		for _, oldName := range record.OldNames {
			if strings.TrimSpace(oldName) != "" {
				evidence = append(evidence, CatalogueEvidence{SourceField: "homebrew.oldname", Value: oldName})
			}
		}
		for _, versioned := range record.VersionedFormulae {
			if strings.TrimSpace(versioned) != "" {
				evidence = append(evidence, CatalogueEvidence{SourceField: "homebrew.versioned_formula", Value: versioned})
			}
		}
	}
	repositoryList := make([]string, 0, len(repositories))
	for repository := range repositories {
		repositoryList = append(repositoryList, repository)
	}
	sort.Strings(repositoryList)
	for _, repository := range repositoryList {
		evidence = append(evidence, index.Evidence[repository]...)
	}

	row := CatalogueRow{Formula: identity, Coordinate: CatalogueCoordinate{Type: CatalogueCoordinatePackage}, Evidence: evidence}
	switch {
	case len(repositoryList) != 1:
		if len(repositoryList) == 0 {
			row.CandidateStatus = CandidateNoCandidate
			row.Rationale = "no normalized upstream repository evidence"
		} else {
			row.CandidateStatus = CandidateAmbiguous
			row.Disposition = CatalogueDispositionAmbiguous
			row.Rationale = "conflicting Homebrew repository evidence requires review"
		}
	case len(index.Coordinates[repositoryList[0]]) == 0:
		row.CandidateStatus = CandidateNoCandidate
		row.Rationale = "no exact normalized repository match in OSV package metadata"
	case len(index.Coordinates[repositoryList[0]]) > 1:
		row.CandidateStatus = CandidateAmbiguous
		row.Disposition = CatalogueDispositionAmbiguous
		row.Rationale = "multiple OSV package coordinates share the upstream repository"
	default:
		row.CandidateStatus = CandidateUnique
		for _, coordinate := range index.Coordinates[repositoryList[0]] {
			row.Coordinate = coordinate
		}
		row.Rationale = "exact normalized repository match requires review"
		if known && len(records) == 1 && row.Coordinate.Ecosystem == osvFormulaEcosystem {
			stableURL := records[0].URLs.Stable.URL
			key := osvPackageKey{repositoryList[0], row.Coordinate.Name}
			entry, matched := index.Packages[key]
			if matched && component.project == key.project && component.repository == key.repository && component.matchesArchive(stableURL) {
				row.Evidence = append(row.Evidence, affectedPackageEvidence(c, row, stableURL, entry))
				row.Rationale = "reviewed source distribution and affected package match; review required"
			}
		}
	}
	if row.Disposition == "" {
		row.Disposition = CatalogueDispositionPending
	}
	return row
}

func addFormulaURL(evidence *[]CatalogueEvidence, repositories map[string]struct{}, sourceField, raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	item := CatalogueEvidence{SourceField: sourceField, RawURL: raw}
	if normalized, ok := normalizeRepositoryURL(raw); ok {
		item.NormalizedRepository = normalized
		repositories[normalized] = struct{}{}
	}
	*evidence = append(*evidence, item)
}

func applyPrior(result GenerationResult, prior Catalogue) GenerationResult {
	priorRows := make(map[FormulaIdentity]CatalogueRow, len(prior.Rows))
	for _, row := range prior.Rows {
		priorRows[row.Formula] = row
	}
	currentRows := make(map[FormulaIdentity]struct{}, len(result.Catalogue.Rows))
	for index := range result.Catalogue.Rows {
		row := result.Catalogue.Rows[index]
		currentRows[row.Formula] = struct{}{}
		previous, exists := priorRows[row.Formula]
		if !exists {
			continue
		}
		unchanged := candidateEquivalent(row, previous)
		carry := unchanged
		if previous.Disposition == CatalogueDispositionApproved {
			// Recheck sufficient evidence in both captures. The package link
			// can survive a new release, but a repository join cannot carry it.
			carry = row.Coordinate == previous.Coordinate && verifiedFormulaReview(prior, previous) && verifiedFormulaEvidence(result.Catalogue, row)
		}
		if carry {
			row.Disposition = previous.Disposition
			row.Reviewer = previous.Reviewer
			row.ReviewedAt = copyTime(previous.ReviewedAt)
			row.Rationale = previous.Rationale
			result.Catalogue.Rows[index] = row
			continue
		}
		if unchanged {
			continue
		}
		result.Catalogue.Rows[index].Disposition = CatalogueDispositionStale
		result.Catalogue.Rows[index].Reviewer = ""
		result.Catalogue.Rows[index].ReviewedAt = nil
		result.Catalogue.Rows[index].Rationale = "source evidence changed; re-review required"
		result.Drifts = append(result.Drifts, InputDrift{
			Source:             driftSource(prior, result.Catalogue),
			Formula:            row.Formula,
			Reason:             "candidate evidence changed",
			PreviousCandidate:  previous.CandidateStatus,
			CurrentCandidate:   row.CandidateStatus,
			PreviousCoordinate: previous.Coordinate,
			CurrentCoordinate:  row.Coordinate,
		})
	}
	for identity, previous := range priorRows {
		if _, exists := currentRows[identity]; exists {
			continue
		}
		previous.Disposition = CatalogueDispositionStale
		previous.Reviewer = ""
		previous.ReviewedAt = nil
		previous.Rationale = "formula disappeared from the Homebrew snapshot; re-review required"
		result.Catalogue.Rows = append(result.Catalogue.Rows, previous)
		result.Drifts = append(result.Drifts, InputDrift{Source: "homebrew", Formula: identity, Reason: "formula disappeared from current snapshot", PreviousCandidate: previous.CandidateStatus, CurrentCandidate: CandidateNoCandidate, PreviousCoordinate: previous.Coordinate})
	}
	if prior.HomebrewSnapshot.SHA256 != result.Catalogue.HomebrewSnapshot.SHA256 && !hasSourceLevelDrift(result.Drifts, "homebrew") {
		result.Drifts = append(result.Drifts, InputDrift{Source: "homebrew", Reason: "snapshot digest changed"})
	}
	if prior.OSVSnapshot.SHA256 != result.Catalogue.OSVSnapshot.SHA256 && !hasSourceLevelDrift(result.Drifts, "osv") {
		result.Drifts = append(result.Drifts, InputDrift{Source: "osv", Reason: "snapshot digest changed"})
	}
	result.Catalogue = CanonicalizeCatalogue(result.Catalogue)
	sort.SliceStable(result.Drifts, func(left, right int) bool {
		if result.Drifts[left].Source != result.Drifts[right].Source {
			return result.Drifts[left].Source < result.Drifts[right].Source
		}
		return formulaIdentityLess(result.Drifts[left].Formula, result.Drifts[right].Formula)
	})
	return result
}

func candidateEquivalent(current, previous CatalogueRow) bool {
	left := candidateRowFingerprint{Formula: current.Formula, Coordinate: current.Coordinate, CandidateStatus: current.CandidateStatus, Evidence: CanonicalizeCatalogue(Catalogue{Rows: []CatalogueRow{current}}).Rows[0].Evidence}
	right := candidateRowFingerprint{Formula: previous.Formula, Coordinate: previous.Coordinate, CandidateStatus: previous.CandidateStatus, Evidence: CanonicalizeCatalogue(Catalogue{Rows: []CatalogueRow{previous}}).Rows[0].Evidence}
	return reflect.DeepEqual(left, right)
}

type candidateRowFingerprint struct {
	Formula         FormulaIdentity
	Coordinate      CatalogueCoordinate
	CandidateStatus CandidateStatus
	Evidence        []CatalogueEvidence
}

func copyTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	cloned := value.UTC()
	return &cloned
}

func driftSource(prior Catalogue, current Catalogue) string {
	if prior.HomebrewSnapshot.SHA256 != current.HomebrewSnapshot.SHA256 && prior.OSVSnapshot.SHA256 != current.OSVSnapshot.SHA256 {
		return "homebrew+osv"
	}
	if prior.HomebrewSnapshot.SHA256 != current.HomebrewSnapshot.SHA256 {
		return "homebrew"
	}
	return "osv"
}

func hasSourceLevelDrift(drifts []InputDrift, source string) bool {
	for _, drift := range drifts {
		if drift.Source == source && drift.Formula == (FormulaIdentity{}) {
			return true
		}
	}
	return false
}
