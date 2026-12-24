package availabilityindex

import (
	"bytes"
	"encoding/json"
	"maps"
	"testing"
	"time"
)

func TestAvailabilityIndexLimitsCarryTheEmbeddedCeilings(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// Decode the published expectations independently. Days are signed here
	// because the successfully loaded durations fit in time.Duration.
	var doc struct {
		MaxEntries       uint64 `json:"maxEntries"`
		MaxPayloadBytes  uint64 `json:"maxPayloadBytes"`
		StaleAfterDays   int64  `json:"staleAfterDays"`
		ExpiredAfterDays int64  `json:"expiredAfterDays"`
	}
	if err := json.Unmarshal(availabilityIndexLimitsJSON, &doc); err != nil {
		t.Fatal(err)
	}
	if limits.MaxEntries != doc.MaxEntries || limits.MaxPayloadBytes != doc.MaxPayloadBytes {
		t.Fatalf("ceilings = %d entries / %d bytes, want %d / %d", limits.MaxEntries, limits.MaxPayloadBytes, doc.MaxEntries, doc.MaxPayloadBytes)
	}
	const day = 24 * time.Hour
	if limits.StaleAfter != time.Duration(doc.StaleAfterDays)*day || limits.ExpiredAfter != time.Duration(doc.ExpiredAfterDays)*day {
		t.Fatalf("freshness = %v / %v, want %d / %d days", limits.StaleAfter, limits.ExpiredAfter, doc.StaleAfterDays, doc.ExpiredAfterDays)
	}
}

func TestAvailabilityIndexLimitsRejectAmbiguousOrUnsafeAuthority(t *testing.T) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(availabilityIndexLimitsJSON, &doc); err != nil {
		t.Fatal(err)
	}
	change := func(key, value string) []byte {
		t.Helper()
		changed := maps.Clone(doc)
		if value == "" {
			delete(changed, key)
		} else {
			changed[key] = json.RawMessage(value)
		}
		raw, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, raw := range map[string][]byte{
		"duplicate":               bytes.Replace(availabilityIndexLimitsJSON, []byte(`{`), []byte(`{"formatVersion":1,`), 1),
		"unknown":                 change("extra", "1"),
		"version":                 change("formatVersion", "2"),
		"zero entries":            change("maxEntries", "0"),
		"missing":                 change("maxEntries", ""),
		"expired not after stale": change("expiredAfterDays", string(doc["staleAfterDays"])),
		"trailing":                append(append([]byte{}, availabilityIndexLimitsJSON...), []byte("{}")...),
	} {
		if _, err := parseLimits(raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
