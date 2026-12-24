// Package serverlimits holds the limits every BrewMDM HTTP server shares. It
// uses only the standard library, so the smallest server can import it.
package serverlimits

import (
	_ "embed"
	"encoding/json"
)

//go:embed http-server-limits.v1.json
var limitsJSON []byte

// HeaderBytes is the most request header a server reads. A device signature
// header is a few KiB, and so are the headers a proxy adds.
var HeaderBytes = func() int {
	var limits struct {
		FormatVersion int `json:"formatVersion"`
		HeaderBytes   int `json:"headerBytes"`
	}
	if json.Unmarshal(limitsJSON, &limits) != nil || limits.FormatVersion != 1 || limits.HeaderBytes <= 0 {
		panic("invalid embedded HTTP server limits")
	}
	return limits.HeaderBytes
}()
