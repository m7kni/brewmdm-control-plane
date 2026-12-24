package availabilityindex

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
)

//go:embed availability-index-limits.v1.json
var availabilityIndexLimitsJSON []byte

// Limits bound the embedded availability registry. Review any ceiling increase
// as a change to the format. The generator never truncates the registry.
type Limits struct {
	MaxEntries               uint64
	MaxPayloadBytes          uint64
	MaxIdentityBytes         uint64
	MaxInputDigests          uint64
	MaxGeneratorVersionBytes uint64
	// StaleAfter is the age of the source snapshot above which answers carry a stale warning.
	StaleAfter time.Duration
	// ExpiredAfter is the age above which the effective authoring availability is unknown.
	ExpiredAfter time.Duration
}

type availabilityIndexLimitsDocument struct {
	FormatVersion            uint64 `json:"formatVersion"`
	MaxEntries               uint64 `json:"maxEntries"`
	MaxPayloadBytes          uint64 `json:"maxPayloadBytes"`
	MaxIdentityBytes         uint64 `json:"maxIdentityBytes"`
	MaxInputDigests          uint64 `json:"maxInputDigests"`
	MaxGeneratorVersionBytes uint64 `json:"maxGeneratorVersionBytes"`
	StaleAfterDays           uint64 `json:"staleAfterDays"`
	ExpiredAfterDays         uint64 `json:"expiredAfterDays"`
}

func LimitsV1() (Limits, error) {
	return parseLimits(availabilityIndexLimitsJSON)
}

func parseLimits(raw []byte) (Limits, error) {
	invalid := errors.New("invalid availability index limits")
	if rejectDuplicateKeys(raw) != nil {
		return Limits{}, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var d availabilityIndexLimitsDocument
	if decoder.Decode(&d) != nil {
		return Limits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Limits{}, invalid
	}
	const day = 24 * time.Hour
	for _, value := range []uint64{d.MaxEntries, d.MaxPayloadBytes, d.MaxIdentityBytes, d.MaxInputDigests, d.MaxGeneratorVersionBytes} {
		if value == 0 || value >= uint64(math.MaxInt32) {
			return Limits{}, invalid
		}
	}
	for _, value := range []uint64{d.StaleAfterDays, d.ExpiredAfterDays} {
		if value == 0 || value > uint64(math.MaxInt64)/uint64(day) {
			return Limits{}, invalid
		}
	}
	if d.FormatVersion != 1 || d.ExpiredAfterDays <= d.StaleAfterDays {
		return Limits{}, invalid
	}
	return Limits{
		MaxEntries:               d.MaxEntries,
		MaxPayloadBytes:          d.MaxPayloadBytes,
		MaxIdentityBytes:         d.MaxIdentityBytes,
		MaxInputDigests:          d.MaxInputDigests,
		MaxGeneratorVersionBytes: d.MaxGeneratorVersionBytes,
		StaleAfter:               time.Duration(d.StaleAfterDays) * day,   // #nosec G115 -- checked above to fit time.Duration.
		ExpiredAfter:             time.Duration(d.ExpiredAfterDays) * day, // #nosec G115 -- checked above to fit time.Duration.
	}, nil
}
