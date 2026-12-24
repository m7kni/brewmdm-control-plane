package declarative

import (
	"bytes"
	_ "embed"
	"encoding/json"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
)

//go:embed status-report-limits.v1.json
var statusLimitsDocument []byte

type statusLimits struct {
	MaximumReportBytes      int `json:"maximum_report_bytes"`
	MaximumStatusItems      int `json:"maximum_status_items"`
	MaximumStatusFacts      int `json:"maximum_status_facts"`
	MaximumDeclarationBytes int `json:"maximum_declaration_bytes"`
	MaximumFactValueBytes   int `json:"maximum_fact_value_bytes"`
	MaximumListEntries      int `json:"maximum_list_entries"`
}

var configuredStatusLimits = func() statusLimits {
	var result statusLimits
	decoder := json.NewDecoder(bytes.NewReader(statusLimitsDocument))
	decoder.DisallowUnknownFields()
	// A report arrives inside one check-in message, so its bound never passes
	// that message's.
	if decoder.Decode(&result) != nil || result.MaximumReportBytes <= 0 || result.MaximumReportBytes > checkinlimits.MaximumMessageBytes() ||
		result.MaximumStatusItems <= 0 || result.MaximumStatusFacts <= 0 || result.MaximumDeclarationBytes <= 0 ||
		result.MaximumFactValueBytes <= 0 || result.MaximumListEntries <= 0 {
		panic("invalid embedded status report limits")
	}
	return result
}()

var (
	maxReportBytes      = configuredStatusLimits.MaximumReportBytes
	maxStatusItems      = configuredStatusLimits.MaximumStatusItems
	maxStatusFacts      = configuredStatusLimits.MaximumStatusFacts
	maxDeclarationBytes = configuredStatusLimits.MaximumDeclarationBytes
	maxFactValueBytes   = configuredStatusLimits.MaximumFactValueBytes
	maxArrayItems       = configuredStatusLimits.MaximumListEntries
)
