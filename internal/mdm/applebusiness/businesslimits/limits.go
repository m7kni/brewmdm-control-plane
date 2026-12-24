// Package businesslimits holds the Apple Business API integration's numeric
// bounds, read only from apple-business-limits.v1.json. It depends on
// nothing in the integration, so the client, the activity service and the
// audit vocabulary all read the one source.
package businesslimits

import (
	_ "embed"
	"encoding/json"
)

//go:embed apple-business-limits.v1.json
var limitsJSON []byte

// Limits are the bounds in apple-business-limits.v1.json.
type Limits struct {
	AssertionLifetimeSeconds int64
	MaxAccessTokenTTLSeconds int64
	RefreshBeforeSeconds     int64
	RequestTimeoutSeconds    int64
	CredentialPEMBytes       int
	CredentialFileBytes      int64
	ResourceIDBytes          int
	CursorBytes              int
	TokenResponseBytes       int64
	DeviceResponseBytes      int64
	ActivityResponseBytes    int64
	PageItems                int
	ServerDevicePageItems    int
	SyncMaxPages             int
	DetailReadsPerPass       int
	ActivityMaxDevices       int
	MigrationDeadlineMaxDays int
}

var current = func() *Limits {
	var v Limits
	if err := json.Unmarshal(limitsJSON, &v); err != nil {
		panic("invalid embedded Apple Business limits")
	}
	return &v
}()

// Current returns the process's bounds. Callers read them; only tests in the
// integration change them, through the same pointer, so every reader sees
// one value.
func Current() *Limits { return current }
