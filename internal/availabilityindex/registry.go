package availabilityindex

import (
	"errors"
	"sort"
	"time"
)

// FreshnessState is the version 1 age state of a registry.
type FreshnessState string

const (
	StateCurrent FreshnessState = "current"
	StateStale   FreshnessState = "stale"
	StateExpired FreshnessState = "expired"
)

// ErrFutureSourceAsOf is returned when sourceAsOf is after the clock: a future timestamp is
// invalid, never age zero.
var ErrFutureSourceAsOf = errors.New("availability index: sourceAsOf is in the future")

// Freshness is the age of the source snapshot and the state derived from it.
type Freshness struct {
	Age   time.Duration
	State FreshnessState
}

// Provenance is the minimum description of how the mapping was built.
type Provenance struct {
	BuiltAt          time.Time
	SourceAsOf       time.Time
	GeneratorVersion string
	PayloadSHA256    string
}

// WarningRegistryStale is added to every answer from a stale registry.
const WarningRegistryStale = "registry-stale"

// Answer is the result of the pure availability query. Status is the stored (possibly
// historical) value; Effective is what authoring may rely on and is unknown when the registry
// has expired. Nothing here is a URL, byte stream, manifest, mirror assignment or admission.
type Answer struct {
	Status     Status
	Effective  Status
	Freshness  Freshness
	Provenance Provenance
	Warnings   []string
}

// Manifest returns a copy of the validated manifest.
func (r *Registry) Manifest() Manifest {
	m := r.manifest
	m.InputDigests = append([]string(nil), m.InputDigests...)
	return m
}

// Len is the entry count and Bytes the exact payload length.
func (r *Registry) Len() int   { return len(r.entries) }
func (r *Registry) Bytes() int { return r.bytes }

// Digest is the SHA-256 of the whole payload, as a lowercase hex string.
func (r *Registry) Digest() string { return r.digest }

// Entries returns a copy of the sorted entries.
func (r *Registry) Entries() []Entry { return append([]Entry(nil), r.entries...) }

// FreshnessAt calculates age from sourceAsOf.
func (r *Registry) FreshnessAt(now time.Time) (Freshness, error) {
	age := now.Sub(r.manifest.SourceAsOf)
	if age < 0 {
		return Freshness{}, ErrFutureSourceAsOf
	}
	state := StateCurrent
	switch {
	case age > r.limits.ExpiredAfter:
		state = StateExpired
	case age > r.limits.StaleAfter:
		state = StateStale
	}
	return Freshness{Age: age, State: state}, nil
}

// Lookup answers (kind, identity, cell). An absent identity or unknown cell is unknown.
func (r *Registry) Lookup(kind Kind, identity string, cell Cell, now time.Time) (Answer, error) {
	fresh, err := r.FreshnessAt(now)
	if err != nil {
		return Answer{}, err
	}
	answer := Answer{
		Status: StatusUnknown, Freshness: fresh,
		Provenance: Provenance{BuiltAt: r.manifest.BuiltAt, SourceAsOf: r.manifest.SourceAsOf, GeneratorVersion: r.manifest.GeneratorVersion, PayloadSHA256: r.digest},
	}
	if fresh.State == StateStale {
		answer.Warnings = []string{WarningRegistryStale}
	}
	probe := Entry{Kind: kind, Identity: identity}
	i := sort.Search(len(r.entries), func(i int) bool { return !entryLess(r.entries[i], probe) })
	if cell < cellCount && i < len(r.entries) && r.entries[i].Kind == kind && r.entries[i].Identity == identity {
		e, bit := r.entries[i], uint8(1)<<cell
		switch {
		case e.KnownMask&bit == 0:
		case e.HardRefusedMask&bit != 0:
			answer.Status = StatusHardRefused
		case e.BottleMask&bit != 0:
			answer.Status = StatusBottle
		default:
			answer.Status = StatusNoBottle
		}
	}
	answer.Effective = answer.Status
	if fresh.State == StateExpired {
		answer.Effective = StatusUnknown
	}
	return answer, nil
}
