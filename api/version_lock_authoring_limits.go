package adminapi

import (
	_ "embed"
	"encoding/json"
)

//go:embed version-lock-authoring-limits.v1.json
var versionLockAuthoringLimits []byte

// VersionLockSignedDocumentBytes is the upload budget for one upstream snapshot.
func VersionLockSignedDocumentBytes() int64 {
	var limits struct {
		SignedDocumentBytes int64 `json:"signedDocumentBytes"`
	}
	if err := json.Unmarshal(versionLockAuthoringLimits, &limits); err != nil || limits.SignedDocumentBytes <= 0 {
		panic("invalid version-lock authoring limits")
	}
	return limits.SignedDocumentBytes
}
