package adminapi

import (
	"bytes"
	"testing"
)

func TestBenchmarkSourceLimitsParseStrictly(t *testing.T) {
	limits, err := BenchmarkSourceLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// The import ledger's own CHECK holds the canonical bytes to the same bound.
	if limits.CanonicalBytes != 1<<20 || limits.Rules == 0 || limits.FileBytes == 0 || limits.NestingDepth == 0 || limits.YAMLNodes == 0 || limits.RuleIDChars == 0 || limits.RuleDirectories == 0 || limits.ImportPageItems <= 0 {
		t.Fatalf("limits = %+v", limits)
	}
	for name, raw := range map[string][]byte{
		"an unknown field": bytes.Replace(benchmarkSourceLimitsJSON, []byte(`"rules"`), []byte(`"other": 1, "rules"`), 1),
		"a duplicate":      bytes.Replace(benchmarkSourceLimitsJSON, []byte(`"rules"`), []byte(`"rules": 1, "rules"`), 1),
		"a zero bound":     bytes.Replace(benchmarkSourceLimitsJSON, []byte(`"rules": 1024`), []byte(`"rules": 0`), 1),
		"another version":  bytes.Replace(benchmarkSourceLimitsJSON, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 2`), 1),
		"trailing bytes":   append(bytes.Clone(benchmarkSourceLimitsJSON), '1'),
	} {
		if bytes.Equal(raw, benchmarkSourceLimitsJSON) {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if _, err := parseBenchmarkSourceLimits(raw); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
