package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
)

//go:embed benchmark-source-limits.v1.json
var benchmarkSourceLimitsJSON []byte

// BenchmarkSourceLimits bound benchmark projection, stored revisions and each
// page of the import ledger.
type BenchmarkSourceLimits struct {
	// FileBytes bounds each upstream file read.
	FileBytes uint64
	// NestingDepth and YAMLNodes bound one parsed upstream document.
	NestingDepth uint64
	YAMLNodes    uint64
	// Rules bounds the baseline's rules, RuleIDChars one rule identifier and
	// RuleDirectories the upstream rule directories looked through.
	Rules           uint64
	RuleIDChars     uint64
	RuleDirectories uint64
	// CanonicalBytes bounds one canonical revision.
	CanonicalBytes uint64
	// ImportPageItems bounds the number of imports returned in one page.
	ImportPageItems int
}

type benchmarkSourceLimitsDocument struct {
	FormatVersion   uint64 `json:"formatVersion"`
	FileBytes       uint64 `json:"fileBytes"`
	NestingDepth    uint64 `json:"nestingDepth"`
	YAMLNodes       uint64 `json:"yamlNodes"`
	Rules           uint64 `json:"rules"`
	RuleIDChars     uint64 `json:"ruleIdChars"`
	RuleDirectories uint64 `json:"ruleDirectories"`
	CanonicalBytes  uint64 `json:"canonicalBytes"`
	ImportPageItems int    `json:"importPageItems"`
}

// BenchmarkSourceLimitsV1 reads the embedded limits file.
func BenchmarkSourceLimitsV1() (BenchmarkSourceLimits, error) {
	return parseBenchmarkSourceLimits(benchmarkSourceLimitsJSON)
}

func parseBenchmarkSourceLimits(raw []byte) (BenchmarkSourceLimits, error) {
	invalid := errors.New("invalid benchmark source limits")
	if duplicateJSONKeys(raw) {
		return BenchmarkSourceLimits{}, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document benchmarkSourceLimitsDocument
	if decoder.Decode(&document) != nil || document.FormatVersion != 1 || document.ImportPageItems <= 0 || document.ImportPageItems >= math.MaxInt32 {
		return BenchmarkSourceLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return BenchmarkSourceLimits{}, invalid
	}
	for _, value := range []uint64{document.FileBytes, document.NestingDepth, document.YAMLNodes, document.Rules, document.RuleIDChars, document.RuleDirectories, document.CanonicalBytes} {
		if value == 0 || value >= uint64(math.MaxInt32) {
			return BenchmarkSourceLimits{}, invalid
		}
	}
	return BenchmarkSourceLimits{
		FileBytes: document.FileBytes, NestingDepth: document.NestingDepth, YAMLNodes: document.YAMLNodes, Rules: document.Rules,
		RuleIDChars: document.RuleIDChars, RuleDirectories: document.RuleDirectories, CanonicalBytes: document.CanonicalBytes, ImportPageItems: document.ImportPageItems,
	}, nil
}
