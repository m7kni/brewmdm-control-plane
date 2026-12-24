// Package availabilityindex is the embedded, derived availability registry: a bounded
// (kind, identity) -> per-cell status map built into the binary. It carries no bottle, manifest,
// URL or artifact bytes and implements no artifact, mirror or materialisation interface.
// docs/embedded-availability-index.md is the contract.
package availabilityindex

// go generate (and so gen-check) verifies the committed registry: structure, ceilings and its
// recorded digest. It never rewrites it; regenerating is the explicit just availability-index-refresh.
//go:generate go run ../../tools/availabilityindexgen -verify embedded/registry.v1

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// FormatID and FormatVersion identify the version 1 payload.
	FormatID      = "brewmdm-availability-index"
	FormatVersion = 1

	timestampLayout = "2006-01-02T15:04:05Z"
)

// Kind is a package kind.
type Kind string

const (
	KindCask    Kind = "cask"
	KindFormula Kind = "formula"
)

// Cell is a platform/architecture pair; its value is its bit in every mask.
type Cell uint8

const (
	CellMacOSArm64 Cell = iota
	CellMacOSX86_64
	CellLinuxArm64
	CellLinuxX86_64
	cellCount
)

var cellNames = [cellCount]string{"macos/arm64", "macos/x86_64", "linux/arm64", "linux/x86_64"}

// linuxMask is the set of Linux cells, the only cells where a cask can be hard-refused.
const linuxMask uint8 = 1<<CellLinuxArm64 | 1<<CellLinuxX86_64

func (c Cell) String() string {
	if c >= cellCount {
		return "invalid"
	}
	return cellNames[c]
}

// CellFromName resolves a cell name from the fixed version 1 ordering.
func CellFromName(name string) (Cell, bool) {
	for i, candidate := range cellNames {
		if candidate == name {
			return Cell(i), true
		}
	}
	return 0, false
}

// Status is the stored status of one cell.
type Status string

const (
	StatusUnknown     Status = "unknown"
	StatusBottle      Status = "bottle"
	StatusNoBottle    Status = "no-bottle"
	StatusHardRefused Status = "hard-refused"
)

// Entry is one identity. A set bit is the cell at that position in the fixed ordering. A known
// cell in neither status mask is no-bottle; a cell outside KnownMask is unknown.
type Entry struct {
	Kind            Kind
	Identity        string
	KnownMask       uint8
	BottleMask      uint8
	HardRefusedMask uint8
}

// Manifest is the closed header of a payload.
type Manifest struct {
	BuiltAt          time.Time
	SourceAsOf       time.Time
	GeneratorVersion string
	InputDigests     []string
	EntryCount       int
	EntryBytes       int
	EntrySHA256      string
}

// Source is everything Encode needs; the manifest counts and digest are derived.
type Source struct {
	BuiltAt          time.Time
	SourceAsOf       time.Time
	GeneratorVersion string
	InputDigests     []string
	Entries          []Entry
}

// wireManifest fixes the canonical key order: encoding/json writes struct fields in order.
type wireManifest struct {
	Format           string   `json:"format"`
	Version          int      `json:"version"`
	BuiltAt          string   `json:"builtAt"`
	SourceAsOf       string   `json:"sourceAsOf"`
	GeneratorVersion string   `json:"generatorVersion"`
	InputDigests     []string `json:"inputDigests"`
	Cells            []string `json:"cells"`
	EntryCount       int      `json:"entryCount"`
	EntryBytes       int      `json:"entryBytes"`
	EntrySHA256      string   `json:"entrySha256"`
}

var (
	ErrCeilingEntries = errors.New("availability index: entry ceiling exceeded")
	ErrCeilingBytes   = errors.New("availability index: payload byte ceiling exceeded")
	ErrInvalid        = errors.New("availability index: invalid payload")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func canonicalTime(t time.Time) (string, error) {
	if t.IsZero() && t.Year() == 1 {
		return "", invalid("timestamp unset")
	}
	if t.Location() != time.UTC && t.UTC().Format(timestampLayout) != t.Format(timestampLayout) {
		return "", invalid("timestamp is not UTC")
	}
	return t.UTC().Format(timestampLayout), nil
}

func parseTimestamp(text string) (time.Time, error) {
	t, err := time.Parse(timestampLayout, text)
	if err != nil || t.UTC().Format(timestampLayout) != text {
		return time.Time{}, invalid("timestamp %q is not canonical UTC", text)
	}
	return t, nil
}

func validDigest(text string) bool {
	if len(text) != sha256.Size*2 {
		return false
	}
	for _, c := range text {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func identityByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '@' || c == '+' || c == '.' || c == '_' || c == '-' || c == '/'
}

func validateEntry(entry Entry, limits Limits) error {
	if entry.Kind != KindCask && entry.Kind != KindFormula {
		return invalid("unknown kind %q", entry.Kind)
	}
	id := entry.Identity
	if id == "" || uint64(len(id)) > limits.MaxIdentityBytes {
		return invalid("identity length %d", len(id))
	}
	for i := 0; i < len(id); i++ {
		if !identityByte(id[i]) {
			return invalid("identity %q has a byte outside the canonical set", id)
		}
	}
	if id[0] == '/' || id[len(id)-1] == '/' || strings.Contains(id, "//") || strings.Contains(id, "..") {
		return invalid("identity %q is not canonical", id)
	}
	const all = 1<<cellCount - 1
	if entry.KnownMask == 0 || entry.KnownMask > all || entry.BottleMask > all || entry.HardRefusedMask > all {
		return invalid("%s %s: mask out of range or no known cell", entry.Kind, id)
	}
	if entry.BottleMask&entry.HardRefusedMask != 0 {
		return invalid("%s %s: status masks overlap", entry.Kind, id)
	}
	if (entry.BottleMask|entry.HardRefusedMask)&^entry.KnownMask != 0 {
		return invalid("%s %s: status mask outside knownMask", entry.Kind, id)
	}
	if entry.HardRefusedMask != 0 && (entry.Kind != KindCask || entry.HardRefusedMask&^linuxMask != 0) {
		return invalid("%s %s: hard-refused applies only to a cask on Linux", entry.Kind, id)
	}
	return nil
}

func entryLess(a, b Entry) bool {
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	return a.Identity < b.Identity
}

func appendEntry(out []byte, e Entry) []byte {
	out = append(out, e.Kind...)
	out = append(out, '\t')
	out = append(out, e.Identity...)
	for _, mask := range []uint8{e.KnownMask, e.BottleMask, e.HardRefusedMask} {
		out = append(out, '\t')
		out = strconv.AppendUint(out, uint64(mask), 16)
	}
	return append(out, '\n')
}

func validateManifestFields(m Manifest, limits Limits) error {
	if m.GeneratorVersion == "" || uint64(len(m.GeneratorVersion)) > limits.MaxGeneratorVersionBytes {
		return invalid("generator version length %d", len(m.GeneratorVersion))
	}
	for i := 0; i < len(m.GeneratorVersion); i++ {
		if !generatorVersionByte(m.GeneratorVersion[i]) {
			return invalid("generator version has a byte outside the canonical set")
		}
	}
	if uint64(len(m.InputDigests)) > limits.MaxInputDigests {
		return invalid("%d input digests", len(m.InputDigests))
	}
	for i, d := range m.InputDigests {
		if !validDigest(d) || (i > 0 && m.InputDigests[i-1] >= d) {
			return invalid("input digests must be lowercase SHA-256, sorted and unique")
		}
	}
	if m.SourceAsOf.After(m.BuiltAt) {
		return invalid("sourceAsOf is after builtAt")
	}
	return nil
}

func encodeManifest(m Manifest) ([]byte, error) {
	built, err := canonicalTime(m.BuiltAt)
	if err != nil {
		return nil, err
	}
	asOf, err := canonicalTime(m.SourceAsOf)
	if err != nil {
		return nil, err
	}
	digests := m.InputDigests
	if digests == nil {
		digests = []string{}
	}
	line, err := json.Marshal(wireManifest{
		Format: FormatID, Version: FormatVersion, BuiltAt: built, SourceAsOf: asOf,
		GeneratorVersion: m.GeneratorVersion, InputDigests: digests, Cells: cellNames[:],
		EntryCount: m.EntryCount, EntryBytes: m.EntryBytes, EntrySHA256: m.EntrySHA256,
	})
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

// Encode builds the canonical payload: one manifest line of compact JSON in fixed key order,
// then the entry section, one line per entry, sorted bytewise by (kind, identity):
//
//	<kind> TAB <identity> TAB <knownMask> TAB <bottleMask> TAB <hardRefusedMask> LF
//
// each mask a single lowercase hex digit. It fails, and never truncates, when a ceiling is
// crossed. The same Source always yields the same bytes.
func Encode(src Source, limits Limits) ([]byte, error) {
	if uint64(len(src.Entries)) > limits.MaxEntries {
		return nil, fmt.Errorf("%w: %d entries, ceiling %d", ErrCeilingEntries, len(src.Entries), limits.MaxEntries)
	}
	entries := append([]Entry(nil), src.Entries...)
	sort.Slice(entries, func(i, j int) bool { return entryLess(entries[i], entries[j]) })
	var section []byte
	for i, e := range entries {
		if err := validateEntry(e, limits); err != nil {
			return nil, err
		}
		if i > 0 && !entryLess(entries[i-1], e) {
			return nil, invalid("duplicate identity %s %s", e.Kind, e.Identity)
		}
		section = appendEntry(section, e)
		if uint64(len(section)) > limits.MaxPayloadBytes {
			return nil, fmt.Errorf("%w: entry section passes %d bytes", ErrCeilingBytes, limits.MaxPayloadBytes)
		}
	}
	sum := sha256.Sum256(section)
	manifest := Manifest{
		BuiltAt: src.BuiltAt, SourceAsOf: src.SourceAsOf, GeneratorVersion: src.GeneratorVersion,
		InputDigests: append([]string(nil), src.InputDigests...), EntryCount: len(entries),
		EntryBytes: len(section), EntrySHA256: hex.EncodeToString(sum[:]),
	}
	sort.Strings(manifest.InputDigests)
	if err := validateManifestFields(manifest, limits); err != nil {
		return nil, err
	}
	line, err := encodeManifest(manifest)
	if err != nil {
		return nil, err
	}
	if uint64(len(line)+len(section)) > limits.MaxPayloadBytes {
		return nil, fmt.Errorf("%w: payload is %d bytes, ceiling %d", ErrCeilingBytes, len(line)+len(section), limits.MaxPayloadBytes)
	}
	return append(line, section...), nil
}

// Registry is a validated payload ready for queries.
type Registry struct {
	manifest Manifest
	entries  []Entry
	bytes    int
	digest   string
	limits   Limits
}

// Parse validates the whole payload structurally and by digest. It rejects unknown fields,
// non-canonical manifest bytes or timestamps, duplicate or unordered identities, invalid masks,
// count, length or digest mismatch and trailing data.
func Parse(raw []byte, limits Limits) (*Registry, error) {
	if uint64(len(raw)) > limits.MaxPayloadBytes {
		return nil, fmt.Errorf("%w: payload is %d bytes, ceiling %d", ErrCeilingBytes, len(raw), limits.MaxPayloadBytes)
	}
	newline := bytes.IndexByte(raw, '\n')
	if newline < 0 {
		return nil, invalid("no manifest line")
	}
	line, section := raw[:newline+1], raw[newline+1:]
	decoder := json.NewDecoder(bytes.NewReader(line[:newline]))
	decoder.DisallowUnknownFields()
	var wire wireManifest
	if err := decoder.Decode(&wire); err != nil {
		return nil, invalid("manifest: %v", err)
	}
	if _, err := decoder.Token(); err == nil {
		return nil, invalid("data after the manifest object")
	}
	if wire.Format != FormatID || wire.Version != FormatVersion {
		return nil, invalid("format %q version %d", wire.Format, wire.Version)
	}
	if len(wire.Cells) != int(cellCount) {
		return nil, invalid("cell ordering")
	}
	for i, name := range wire.Cells {
		if name != cellNames[i] {
			return nil, invalid("cell ordering")
		}
	}
	built, err := parseTimestamp(wire.BuiltAt)
	if err != nil {
		return nil, err
	}
	asOf, err := parseTimestamp(wire.SourceAsOf)
	if err != nil {
		return nil, err
	}
	manifest := Manifest{
		BuiltAt: built, SourceAsOf: asOf, GeneratorVersion: wire.GeneratorVersion,
		InputDigests: wire.InputDigests, EntryCount: wire.EntryCount, EntryBytes: wire.EntryBytes, EntrySHA256: wire.EntrySHA256,
	}
	if err := validateManifestFields(manifest, limits); err != nil {
		return nil, err
	}
	// Canonical bytes: re-encoding must reproduce the line exactly (key order, spacing, null).
	canonical, err := encodeManifest(manifest)
	if err != nil || !bytes.Equal(canonical, line) {
		return nil, invalid("manifest is not canonical")
	}
	if manifest.EntryCount < 0 || uint64(manifest.EntryCount) > limits.MaxEntries {
		return nil, fmt.Errorf("%w: %d entries, ceiling %d", ErrCeilingEntries, manifest.EntryCount, limits.MaxEntries)
	}
	if manifest.EntryBytes != len(section) {
		return nil, invalid("entry section is %d bytes, manifest says %d", len(section), manifest.EntryBytes)
	}
	sum := sha256.Sum256(section)
	if hex.EncodeToString(sum[:]) != manifest.EntrySHA256 {
		return nil, invalid("entry section digest mismatch")
	}
	entries := make([]Entry, 0, manifest.EntryCount)
	rest := section
	for len(rest) > 0 {
		end := bytes.IndexByte(rest, '\n')
		if end < 0 {
			return nil, invalid("entry section does not end in a newline")
		}
		entry, err := parseEntryLine(string(rest[:end]), limits)
		if err != nil {
			return nil, err
		}
		if n := len(entries); n > 0 && !entryLess(entries[n-1], entry) {
			return nil, invalid("entries out of order or duplicated at %s %s", entry.Kind, entry.Identity)
		}
		if len(entries) >= manifest.EntryCount {
			return nil, invalid("more entries than the manifest count")
		}
		entries = append(entries, entry)
		rest = rest[end+1:]
	}
	if len(entries) != manifest.EntryCount {
		return nil, invalid("%d entries, manifest says %d", len(entries), manifest.EntryCount)
	}
	whole := sha256.Sum256(raw)
	return &Registry{manifest: manifest, entries: entries, bytes: len(raw), digest: hex.EncodeToString(whole[:]), limits: limits}, nil
}

func parseEntryLine(line string, limits Limits) (Entry, error) {
	fields := strings.Split(line, "\t")
	if len(fields) != 5 {
		return Entry{}, invalid("entry line has %d fields", len(fields))
	}
	var masks [3]uint8
	for i, text := range fields[2:] {
		if len(text) != 1 {
			return Entry{}, invalid("mask %q is not one hex digit", text)
		}
		value, err := strconv.ParseUint(text, 16, 8)
		if err != nil || strings.ToLower(text) != text {
			return Entry{}, invalid("mask %q is not one lowercase hex digit", text)
		}
		masks[i] = uint8(value) // #nosec G115 -- a single hex digit is at most 15.
	}
	entry := Entry{Kind: Kind(fields[0]), Identity: fields[1], KnownMask: masks[0], BottleMask: masks[1], HardRefusedMask: masks[2]}
	if err := validateEntry(entry, limits); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

// generatorVersionByte reports whether c is in the canonical generator version byte set.
func generatorVersionByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '.', c == '-', c == '+', c == '_':
		return true
	}
	return false
}
