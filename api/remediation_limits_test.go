package adminapi

import (
	"bytes"
	"testing"
)

func TestRemediationLimitsStrictReader(t *testing.T) {
	if _, err := RemediationLimitsV1(); err != nil {
		t.Fatal(err)
	}
	replace := func(old, next string) []byte {
		t.Helper()
		if !bytes.Contains(remediationLimitsJSON, []byte(old)) {
			t.Fatalf("limits no longer contain %q", old)
		}
		return bytes.Replace(remediationLimitsJSON, []byte(old), []byte(next), 1)
	}
	for name, raw := range map[string][]byte{
		"format":                      replace(`"formatVersion": 1`, `"formatVersion": 2`),
		"duplicate":                   replace(`"formatVersion": 1`, `"formatVersion": 1,"formatVersion": 1`),
		"unknown":                     replace(`"waveLimitMinimum"`, `"unknown"`),
		"missing":                     replace(`"confidencePercentExclusiveMinimum": 0,`, ``),
		"null":                        replace(`"waveLimitMinimum": 1`, `"waveLimitMinimum": null`),
		"fraction":                    replace(`"waveLimitMinimum": 1`, `"waveLimitMinimum": 1.5`),
		"zero wave":                   replace(`"waveLimitMinimum": 1`, `"waveLimitMinimum": 0`),
		"zero duration":               replace(`"durationMinimumSeconds": 1`, `"durationMinimumSeconds": 0`),
		"duration past time.Duration": replace(`9223372036`, `9223372037`),
		"wave maximum below minimum":  replace(`"waveLimitMaximum": 1000`, `"waveLimitMaximum": 0`),
		"confidence above a whole":    replace(`"confidencePercentMaximum": 100`, `"confidencePercentMaximum": 101`),
		"negative confidence":         replace(`"confidencePercentExclusiveMinimum": 0`, `"confidencePercentExclusiveMinimum": -1`),
		"trailing":                    append(append([]byte{}, remediationLimitsJSON...), []byte(`{}`)...),
	} {
		if _, err := parseRemediationLimits(raw); err == nil {
			t.Errorf("%s: invalid limits admitted: %s", name, raw)
		}
	}
}
