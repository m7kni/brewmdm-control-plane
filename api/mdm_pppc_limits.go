package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

//go:embed mdm-pppc-limits.v1.json
var mdmPPPCLimitsJSON []byte

var pppcCodeRequirementLimit = sync.OnceValues(func() (int, error) {
	return parsePPPCCodeRequirementLimit(mdmPPPCLimitsJSON)
})

// PPPCCodeRequirementUTF8BytesV1 is the inclusive byte limit for the PPPC
// identity's CodeRequirement. It is shared by profile validation and backup.
func PPPCCodeRequirementUTF8BytesV1() (int, error) { return pppcCodeRequirementLimit() }

func parsePPPCCodeRequirementLimit(raw []byte) (int, error) {
	invalid := errors.New("invalid PPPC limits")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return 0, invalid
	}
	version, requirement := 0, 0
	for decoder.More() {
		key, err := decoder.Token()
		var value int
		if err != nil || decoder.Decode(&value) != nil || value <= 0 {
			return 0, invalid
		}
		switch {
		case key == "formatVersion" && version == 0:
			version = value
		case key == "codeRequirementUtf8Bytes" && requirement == 0:
			requirement = value
		default:
			return 0, invalid
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || version != 1 || requirement == 0 {
		return 0, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return 0, invalid
	}
	return requirement, nil
}
