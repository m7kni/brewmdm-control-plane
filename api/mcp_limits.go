package adminapi

import (
	_ "embed"
	"encoding/json"
	"errors"
)

//go:embed mcp-limits.v1.json
var mcpLimitsV1Source []byte

// MCPRequestBytesV1 bounds the entire MCP message, including its arguments.
func MCPRequestBytesV1() (int64, error) {
	var limits struct {
		FormatVersion int   `json:"formatVersion"`
		RequestBytes  int64 `json:"requestBytes"`
	}
	if err := json.Unmarshal(mcpLimitsV1Source, &limits); err != nil || limits.FormatVersion != 1 || limits.RequestBytes <= 0 {
		return 0, errors.New("MCP request limit is invalid")
	}
	return limits.RequestBytes, nil
}
