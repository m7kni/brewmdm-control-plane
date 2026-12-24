package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

//go:embed filevault-rotation-limits.v1.json
var fileVaultRotationLimitsJSON []byte

// FileVaultRotationLimits bound the scheduled FileVault personal recovery key
// rotation (BMC-0385). The interval an Owner sets is an Owner API input, so its
// bounds live in admin-api-limits.v1.json beside the other Owner-set
// thresholds the console reads; the server-only cadence lives in
// filevault-rotation-limits.v1.json. Each number has exactly one source.
type FileVaultRotationLimits struct {
	// IntervalMonthsMinimum and IntervalMonthsMaximum bound the rotation
	// interval an Owner sets on a FileVault document; no interval is off.
	IntervalMonthsMinimum uint64
	IntervalMonthsMaximum uint64
	// RetryHours spaces scheduled attempts for one device: a due device whose
	// last rotation request is younger than this is not asked again.
	RetryHours uint64
	// OverdueDays is how long after its due instant a rotation that has not
	// completed is reported overdue and raises the missed alarm.
	OverdueDays uint64
	// SweepDevices bounds the devices one maintenance pass schedules and the
	// devices it examines for alarms.
	SweepDevices uint64
	// ObsoleteAlarmRetentionDays retains obsolete claims by database time.
	ObsoleteAlarmRetentionDays uint64
	// AlarmRetentionRows bounds deleted claims in one maintenance pass.
	AlarmRetentionRows uint64
}

// The readers bound every field to at most 1<<16, so these conversions
// cannot overflow.

// IntervalMonthsBounds is the inclusive interval range an Owner may set.
func (l FileVaultRotationLimits) IntervalMonthsBounds() (minimum, maximum int) {
	return int(l.IntervalMonthsMinimum), int(l.IntervalMonthsMaximum) // #nosec G115 -- bounded to 24 by the Owner API limits reader.
}

// Retry is the spacing between scheduled attempts for one device.
func (l FileVaultRotationLimits) Retry() time.Duration {
	return time.Duration(l.RetryHours) * time.Hour // #nosec G115 -- bounded to 1<<16 by the limits reader.
}

// OverdueGrace is how long after its due instant a rotation is overdue.
func (l FileVaultRotationLimits) OverdueGrace() time.Duration {
	return time.Duration(l.OverdueDays) * 24 * time.Hour // #nosec G115 -- bounded to 1<<16 by the limits reader.
}

// OverdueDaysValue is OverdueGrace in whole days, for SQL intervals.
func (l FileVaultRotationLimits) OverdueDaysValue() int {
	return int(l.OverdueDays) // #nosec G115 -- bounded to 1<<16 by the limits reader.
}

// SweepBound is the device bound of one maintenance pass.
func (l FileVaultRotationLimits) SweepBound() int64 {
	return int64(l.SweepDevices) // #nosec G115 -- bounded to 256 by the limits reader.
}

// AlarmRetentionDays is the obsolete claim window, in UTC days for SQL.
func (l FileVaultRotationLimits) AlarmRetentionDays() int {
	return int(l.ObsoleteAlarmRetentionDays) // #nosec G115 -- bounded to 1<<16 by the limits reader.
}

// AlarmRetentionBound bounds selected and deleted claims per pass.
func (l FileVaultRotationLimits) AlarmRetentionBound() int64 {
	return int64(l.AlarmRetentionRows) // #nosec G115 -- bounded to 1<<16 by the limits reader.
}

var fileVaultRotationLimitsOnce = sync.OnceValues(func() (FileVaultRotationLimits, error) {
	admin, err := LimitsV1()
	if err != nil {
		return FileVaultRotationLimits{}, err
	}
	return parseFileVaultRotationLimits(fileVaultRotationLimitsJSON, admin)
})

func FileVaultRotationLimitsV1() (FileVaultRotationLimits, error) {
	return fileVaultRotationLimitsOnce()
}

func parseFileVaultRotationLimits(raw []byte, admin Limits) (FileVaultRotationLimits, error) {
	invalid := errors.New("invalid FileVault rotation limits")
	out := FileVaultRotationLimits{IntervalMonthsMinimum: admin.FileVaultRotationIntervalMinimumMonths, IntervalMonthsMaximum: admin.FileVaultRotationIntervalMaximumMonths}
	fields := map[string]*uint64{"retryHours": &out.RetryHours, "overdueDays": &out.OverdueDays, "sweepDevices": &out.SweepDevices, "obsoleteAlarmRetentionDays": &out.ObsoleteAlarmRetentionDays, "alarmRetentionRows": &out.AlarmRetentionRows}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return FileVaultRotationLimits{}, invalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return FileVaultRotationLimits{}, invalid
		}
		seen[key] = true
		var number uint64
		if decoder.Decode(&number) != nil {
			return FileVaultRotationLimits{}, invalid
		}
		if key == "formatVersion" {
			if number != 1 {
				return FileVaultRotationLimits{}, invalid
			}
			continue
		}
		field, ok := fields[key]
		if !ok || number == 0 || number > 1<<16 {
			return FileVaultRotationLimits{}, invalid
		}
		*field = number
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !seen["formatVersion"] || len(seen) != len(fields)+1 {
		return FileVaultRotationLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return FileVaultRotationLimits{}, invalid
	}
	// The interval ceiling is the Owner API limits reader's. The overdue grace
	// covers at least one retry and is shorter than the shortest interval, so
	// a device is never overdue before its next cycle could start. The retry
	// spacing is checked against the command lifetime where that lives, in
	// the rotation package.
	if out.IntervalMonthsMinimum == 0 || out.IntervalMonthsMinimum > out.IntervalMonthsMaximum || out.OverdueDays*24 < out.RetryHours || out.OverdueDays >= 28*out.IntervalMonthsMinimum || out.SweepDevices > 256 {
		return FileVaultRotationLimits{}, invalid
	}
	return out, nil
}
