package adminapi

import (
	_ "embed"
	"encoding/json"
	"errors"
	"math"
	"time"
)

//go:embed ade-sync-limits.v1.json
var adeSyncLimitsJSON []byte

// ADESyncLimits defines the polling, full-fetch and retry policy for ADE device sync.
type ADESyncLimits struct {
	Version                 int   `json:"formatVersion"`
	CadenceSeconds          int64 `json:"cadenceSeconds"`
	MinimumCadenceSeconds   int64 `json:"minimumCadenceSeconds"`
	MaximumCadenceSeconds   int64 `json:"maximumCadenceSeconds"`
	OverdueGraceSeconds     int64 `json:"overdueGraceSeconds"`
	FullFetchDays           int64 `json:"fullFetchDays"`
	MinimumFullFetchDays    int64 `json:"minimumFullFetchDays"`
	MaximumFullFetchDays    int64 `json:"maximumFullFetchDays"`
	CursorMaxAgeDays        int64 `json:"cursorMaxAgeDays"`
	ManualCooldownSeconds   int64 `json:"manualCooldownSeconds"`
	PageRetryCount          int   `json:"pageRetryCount"`
	PageRetryBaseSeconds    int64 `json:"pageRetryBaseSeconds"`
	PageRetryMaximumSeconds int64 `json:"pageRetryMaximumSeconds"`
}

// ADESyncLimitsV1 reads and validates the shipped ADE sync limits.
func ADESyncLimitsV1() (ADESyncLimits, error) {
	var l ADESyncLimits
	seconds := func(n int64) bool { return n > 0 && n <= math.MaxInt64/int64(time.Second) }
	if json.Unmarshal(adeSyncLimitsJSON, &l) != nil || l.Version != 1 ||
		l.MinimumCadenceSeconds <= 0 || l.CadenceSeconds < l.MinimumCadenceSeconds || l.MaximumCadenceSeconds < l.CadenceSeconds ||
		!seconds(l.MaximumCadenceSeconds) || !seconds(l.OverdueGraceSeconds) ||
		l.MinimumFullFetchDays <= 0 || l.FullFetchDays < l.MinimumFullFetchDays || l.MaximumFullFetchDays < l.FullFetchDays ||
		l.CursorMaxAgeDays < l.MaximumFullFetchDays || l.CursorMaxAgeDays > math.MaxInt64/int64(24*time.Hour) || !seconds(l.ManualCooldownSeconds) ||
		l.PageRetryCount <= 0 || l.PageRetryBaseSeconds <= 0 || l.PageRetryMaximumSeconds < l.PageRetryBaseSeconds ||
		!seconds(l.PageRetryMaximumSeconds) || l.PageRetryMaximumSeconds >= l.MinimumCadenceSeconds {
		return ADESyncLimits{}, errors.New("invalid ADE sync limits")
	}
	return l, nil
}

// ADESyncCadenceV1 reports the shipped interval before an Owner override.
func ADESyncCadenceV1() (time.Duration, error) {
	limits, err := ADESyncLimitsV1()
	return time.Duration(limits.CadenceSeconds) * time.Second, err
}

// ADESyncOverdueGraceV1 is how long an enabled schedule may stay due before
// console health reports it overdue (a stalled or unadmitted scheduler).
func ADESyncOverdueGraceV1() (time.Duration, error) {
	limits, err := ADESyncLimitsV1()
	return time.Duration(limits.OverdueGraceSeconds) * time.Second, err
}
