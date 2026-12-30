// Package policyevidence owns the storage limits shared by policy reporters.
package policyevidence

import (
	_ "embed"
	"encoding/json"
)

// Limits are the per-device storage ceilings for policy evidence.
type Limits struct {
	FormatVersion                int `json:"formatVersion"`
	CandidateReportsPerDevice    int `json:"candidateReportsPerDevice"`
	ApplicationReceiptsPerDevice int `json:"applicationReceiptsPerDevice"`
	ApplicationReplaysPerDevice  int `json:"applicationReplaysPerDevice"`
	ApplicationRefusalsPerDevice int `json:"applicationRefusalsPerDevice"`
}

//go:embed policy-evidence-limits.v1.json
var limitsManifest []byte

var limits = func() Limits {
	var result Limits
	// A new receipt, the latest projected outcome and the first setup success
	// can be three distinct receipts.
	const reservedApplicationReceipts = 3
	if err := json.Unmarshal(limitsManifest, &result); err != nil || result.FormatVersion != 1 ||
		result.CandidateReportsPerDevice <= 0 || result.ApplicationReceiptsPerDevice < reservedApplicationReceipts ||
		result.ApplicationReplaysPerDevice < result.ApplicationReceiptsPerDevice || result.ApplicationRefusalsPerDevice <= 0 {
		panic("policyevidence: invalid limits manifest")
	}
	return result
}()

// LimitsV1 returns the embedded policy evidence bounds.
func LimitsV1() Limits { return limits }
