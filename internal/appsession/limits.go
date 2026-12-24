package appsession

import (
	_ "embed"
	"encoding/json"
)

// Limits are the numeric bounds of app sessions, read from the manifest beside
// this file.
type Limits struct {
	FormatVersion             int `json:"formatVersion"`
	BootstrapMaxBytes         int `json:"bootstrapMaxBytes"`
	SessionTokenMaxBytes      int `json:"sessionTokenMaxBytes"`
	RequestMaxBytes           int `json:"requestMaxBytes"`
	BootstrapLifetimeSeconds  int `json:"bootstrapLifetimeSeconds"`
	SessionLifetimeSeconds    int `json:"sessionLifetimeSeconds"`
	UnreceivedSessionSeconds  int `json:"unreceivedSessionSeconds"`
	DeviceAttempts            int `json:"deviceAttempts"`
	DeviceWindowSeconds       int `json:"deviceWindowSeconds"`
	RefusalAuditRows          int `json:"refusalAuditRows"`
	RefusalAuditWindowSeconds int `json:"refusalAuditWindowSeconds"`
	TrackedLimiterKeys        int `json:"trackedLimiterKeys"`
	AppVersionMaxBytes        int `json:"appVersionMaxBytes"`
	ResponseMaxBytes          int `json:"responseMaxBytes"`
	NoticesListed             int `json:"noticesListed"`
}

//go:embed app-session-limits.v1.json
var limitsManifest []byte

var limits = func() Limits {
	var out Limits
	if err := json.Unmarshal(limitsManifest, &out); err != nil || out.FormatVersion != 1 {
		panic("appsession: invalid limits manifest")
	}
	return out
}()

// LimitsV1 returns the embedded bounds.
func LimitsV1() Limits { return limits }
