// Package custompref authors and validates third-party managed preference
// domain payloads: a reverse-DNS domain that has no type in Apple's generated
// schema, plus a typed property-list dictionary. Every numeric bound comes from
// the embedded custompref-limits.v1.json; none is a Go literal.
package custompref

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
)

// These are local authoring and validation budgets, not Apple protocol maxima.
//
//go:embed custompref-limits.v1.json
var limitsJSON []byte

// Limits is the decoded custompref-limits.v1.json.
type Limits struct {
	FormatVersion          int `json:"formatVersion"`
	DomainBytes            int `json:"domainBytes"`
	DomainLabelBytes       int `json:"domainLabelBytes"`
	DomainLabelsMinimum    int `json:"domainLabelsMinimum"`
	DisplayNameBytes       int `json:"displayNameBytes"`
	ProfileIdentifierBytes int `json:"profileIdentifierBytes"`
	NestingDepth           int `json:"nestingDepth"`
	DictionaryKeys         int `json:"dictionaryKeys"`
	ArrayItems             int `json:"arrayItems"`
	TotalValues            int `json:"totalValues"`
	KeyBytes               int `json:"keyBytes"`
	StringBytes            int `json:"stringBytes"`
	PayloadBytes           int `json:"payloadBytes"`
}

// ErrLimitsUnavailable is returned when the embedded limits are malformed. A
// caller must fail closed rather than substitute defaults.
var ErrLimitsUnavailable = errors.New("custom preference limits are unavailable")

// LoadLimits decodes the embedded limits strictly: unknown fields, duplicate
// documents and non-positive bounds are all refused.
func LoadLimits() (Limits, error) { return parseLimits(limitsJSON) }

func parseLimits(raw []byte) (Limits, error) {
	var limits Limits
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&limits) != nil {
		return Limits{}, ErrLimitsUnavailable
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || limits.FormatVersion != 1 {
		return Limits{}, ErrLimitsUnavailable
	}
	for _, bound := range []int{limits.DomainBytes, limits.DomainLabelBytes, limits.DomainLabelsMinimum, limits.DisplayNameBytes, limits.ProfileIdentifierBytes, limits.NestingDepth, limits.DictionaryKeys, limits.ArrayItems, limits.TotalValues, limits.KeyBytes, limits.StringBytes, limits.PayloadBytes} {
		if bound <= 0 {
			return Limits{}, ErrLimitsUnavailable
		}
	}
	return limits, nil
}
