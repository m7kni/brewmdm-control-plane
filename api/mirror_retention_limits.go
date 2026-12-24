package adminapi

import (
	_ "embed" // The mirror retention limits are distributed with the server and CLI.
	"encoding/json"
	"math"
	"time"
)

//go:embed mirror-retention-limits.v1.json
var mirrorRetentionLimitsJSON []byte

// MirrorRetentionLimits bounds online pin snapshots, the rollback window that
// keeps a superseded assignment's objects, and the age of a report prune accepts.
type MirrorRetentionLimits struct {
	MaximumAge     time.Duration
	RollbackWindow time.Duration
	MaximumObjects int
}

var mirrorRetentionLimits = func() MirrorRetentionLimits {
	var limits struct {
		FormatVersion           int
		ReportMaximumAgeSeconds int64
		RollbackWindowSeconds   int64
		MaximumObjects          int
	}
	maximumSeconds := int64(math.MaxInt64 / int64(time.Second))
	if err := json.Unmarshal(mirrorRetentionLimitsJSON, &limits); err != nil || limits.FormatVersion != 1 ||
		limits.ReportMaximumAgeSeconds <= 0 || limits.ReportMaximumAgeSeconds > maximumSeconds ||
		limits.RollbackWindowSeconds <= 0 || limits.RollbackWindowSeconds > maximumSeconds ||
		limits.MaximumObjects <= 0 || limits.MaximumObjects == math.MaxInt {
		panic("invalid mirror retention limits")
	}
	return MirrorRetentionLimits{
		MaximumAge:     time.Duration(limits.ReportMaximumAgeSeconds) * time.Second,
		RollbackWindow: time.Duration(limits.RollbackWindowSeconds) * time.Second,
		MaximumObjects: limits.MaximumObjects,
	}
}()

// MirrorRetentionLimitsV1 returns the limits for the shared mirror assessment format.
func MirrorRetentionLimitsV1() MirrorRetentionLimits { return mirrorRetentionLimits }
