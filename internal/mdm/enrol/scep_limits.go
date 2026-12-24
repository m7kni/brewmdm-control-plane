package enrol

import (
	_ "embed"
	"encoding/json"
)

//go:embed scep-limits.v1.json
var scepLimitsJSON []byte

// maxSCEPRequestBytes is the largest SCEP request a device may send. A real one
// is a few KiB.
var maxSCEPRequestBytes = func() int {
	var limits struct {
		FormatVersion int `json:"formatVersion"`
		RequestBytes  int `json:"requestBytes"`
	}
	if json.Unmarshal(scepLimitsJSON, &limits) != nil || limits.FormatVersion != 1 || limits.RequestBytes <= 0 {
		panic("invalid embedded SCEP limits")
	}
	return limits.RequestBytes
}()
