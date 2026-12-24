package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
)

//go:embed remediation-limits.v1.json
var remediationLimitsJSON []byte

// RemediationLimits bound the automatic remediation policy an administrator
// may save. The server's store and scheduler, the OpenAPI document and the
// console editor all read remediation-limits.v1.json, its only source.
type RemediationLimits struct {
	// ConfidencePercentExclusiveMinimum and ConfidencePercentMaximum bound the
	// minimum confidence, as a percentage: above the first, up to the second.
	ConfidencePercentExclusiveMinimum int64
	ConfidencePercentMaximum          int64
	// DurationMinimumSeconds and DurationMaximumSeconds bound the promotion
	// dwell, the maximum evidence age and a ring's rate window. The maximum
	// always fits time.Duration.
	DurationMinimumSeconds int64
	DurationMaximumSeconds int64
	// WaveLimitMinimum and WaveLimitMaximum bound a ring's upgrades per window.
	WaveLimitMinimum int64
	WaveLimitMaximum int64
}

// RemediationLimitsV1 reads the embedded limits strictly.
func RemediationLimitsV1() (RemediationLimits, error) {
	return parseRemediationLimits(remediationLimitsJSON)
}

func parseRemediationLimits(raw []byte) (RemediationLimits, error) {
	invalid := errors.New("invalid remediation limits")
	if duplicateJSONKeys(raw) {
		return RemediationLimits{}, invalid
	}
	// Pointers tell a missing member from the legitimate zero of the exclusive
	// confidence minimum.
	var document struct {
		FormatVersion                     *int64 `json:"formatVersion"`
		ConfidencePercentExclusiveMinimum *int64 `json:"confidencePercentExclusiveMinimum"`
		ConfidencePercentMaximum          *int64 `json:"confidencePercentMaximum"`
		DurationMinimumSeconds            *int64 `json:"durationMinimumSeconds"`
		DurationMaximumSeconds            *int64 `json:"durationMaximumSeconds"`
		WaveLimitMinimum                  *int64 `json:"waveLimitMinimum"`
		WaveLimitMaximum                  *int64 `json:"waveLimitMaximum"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil {
		return RemediationLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return RemediationLimits{}, invalid
	}
	for _, member := range []*int64{document.FormatVersion, document.ConfidencePercentExclusiveMinimum, document.ConfidencePercentMaximum, document.DurationMinimumSeconds, document.DurationMaximumSeconds, document.WaveLimitMinimum, document.WaveLimitMaximum} {
		if member == nil {
			return RemediationLimits{}, invalid
		}
	}
	out := RemediationLimits{
		ConfidencePercentExclusiveMinimum: *document.ConfidencePercentExclusiveMinimum,
		ConfidencePercentMaximum:          *document.ConfidencePercentMaximum,
		DurationMinimumSeconds:            *document.DurationMinimumSeconds,
		DurationMaximumSeconds:            *document.DurationMaximumSeconds,
		WaveLimitMinimum:                  *document.WaveLimitMinimum,
		WaveLimitMaximum:                  *document.WaveLimitMaximum,
	}
	if *document.FormatVersion != 1 ||
		out.ConfidencePercentExclusiveMinimum < 0 || out.ConfidencePercentMaximum <= out.ConfidencePercentExclusiveMinimum || out.ConfidencePercentMaximum > 100 ||
		out.DurationMinimumSeconds < 1 || out.DurationMaximumSeconds < out.DurationMinimumSeconds || out.DurationMaximumSeconds > math.MaxInt64/int64(time.Second) ||
		out.WaveLimitMinimum < 1 || out.WaveLimitMaximum < out.WaveLimitMinimum || out.WaveLimitMaximum >= math.MaxInt32 {
		return RemediationLimits{}, invalid
	}
	return out, nil
}
