// Package maintenancewindow evaluates subject-neutral blackout policy before
// scheduled work is admitted. Callers identify subjects and supply their time
// zones; the evaluator deliberately knows nothing about command kinds.
package maintenancewindow

import (
	"sort"
	"time"
)

type Kind string

const (
	KindOneOff Kind = "one-off"
	KindWeekly Kind = "weekly"
)

type TimeBasis string

const (
	TimeBasisFixed       TimeBasis = "fixed"
	TimeBasisDeviceLocal TimeBasis = "device-local"
)

type Reason string

const (
	ReasonWindowBlocked       Reason = "window-blocked"
	ReasonTimezoneUnavailable Reason = "device-timezone-unavailable"
)

type WeekdayMask uint8

func (mask WeekdayMask) Includes(day time.Weekday) bool {
	return mask&(1<<day) != 0
}

// Window is a closed interval: matching work is blocked until its end.
// LocalStart and LocalEnd encode wall-clock fields for device-local one-off
// windows; their Location values are ignored.
type Window struct {
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Kind          Kind        `json:"kind"`
	TimeBasis     TimeBasis   `json:"timeBasis"`
	FixedTimezone string      `json:"fixedTimezone"`
	FixedStart    time.Time   `json:"fixedStart"`
	FixedEnd      time.Time   `json:"fixedEnd"`
	LocalStart    time.Time   `json:"localStart"`
	LocalEnd      time.Time   `json:"localEnd"`
	Weekdays      WeekdayMask `json:"weekdays"`
	StartMinute   int         `json:"startMinute"`
	EndMinute     int         `json:"endMinute"`
}

type Decision struct {
	Blocked    bool
	WindowID   string
	WindowName string
	NextOpen   time.Time
	Reason     Reason
}

// Evaluate returns the first blocking window and the first instant at which
// none of the supplied windows blocks. Windows should already be filtered to
// those applying to the subject.
func Evaluate(now time.Time, deviceTimezone string, windows []Window) Decision {
	if now.IsZero() {
		return Decision{}
	}
	now = now.UTC()
	sorted := append([]Window(nil), windows...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	primary := Decision{}
	candidate := now
	// Each ordinary pass moves to the end of at least one window. At most one
	// pass per window is needed to reach a gap; the extra passes cover a window
	// whose end coincides with another window's start.
	for attempts := 0; attempts < len(sorted)+2; attempts++ {
		latest := candidate
		blocked := false
		for _, window := range sorted {
			end, active, reason := activeUntil(candidate, deviceTimezone, window)
			if !active {
				continue
			}
			blocked = true
			if !primary.Blocked {
				primary = Decision{Blocked: true, WindowID: window.ID, WindowName: window.Name, Reason: reason}
			}
			if reason == ReasonTimezoneUnavailable {
				// There is no safe instant at which a local-time policy can
				// be admitted without a zone. Return a bounded retry point;
				// callers can persist the reason and try again later.
				primary.NextOpen = now.Add(24 * time.Hour)
				return primary
			}
			if end.After(latest) {
				latest = end
			}
		}
		if !blocked {
			if primary.Blocked {
				primary.NextOpen = candidate
			}
			return primary
		}
		if !latest.After(candidate) {
			latest = candidate.Add(time.Second)
		}
		candidate = latest
	}
	if primary.Blocked {
		primary.NextOpen = candidate
	}
	return primary
}

func activeUntil(now time.Time, deviceTimezone string, window Window) (time.Time, bool, Reason) {
	if window.Kind == KindOneOff && window.TimeBasis == TimeBasisFixed {
		start, end := window.FixedStart.UTC(), window.FixedEnd.UTC()
		if start.IsZero() || end.IsZero() || !end.After(start) {
			return time.Time{}, false, ""
		}
		return end, !now.Before(start) && now.Before(end), ReasonWindowBlocked
	}
	zoneName := window.FixedTimezone
	if window.TimeBasis == TimeBasisDeviceLocal {
		zoneName = deviceTimezone
		if zoneName == "" {
			return now.Add(24 * time.Hour), true, ReasonTimezoneUnavailable
		}
	}
	location, err := time.LoadLocation(zoneName)
	if err != nil {
		return now.Add(24 * time.Hour), true, ReasonTimezoneUnavailable
	}
	localNow := now.In(location)
	if window.Kind == KindOneOff {
		start := wallTimeIn(window.LocalStart, location)
		end := wallTimeIn(window.LocalEnd, location)
		if window.LocalStart.IsZero() || window.LocalEnd.IsZero() || !end.After(start) {
			return time.Time{}, false, ""
		}
		return end.UTC(), !localNow.Before(start) && localNow.Before(end), ReasonWindowBlocked
	}
	if window.Kind != KindWeekly || window.Weekdays == 0 || window.StartMinute < 0 || window.StartMinute >= 24*60 || window.EndMinute < 0 || window.EndMinute >= 24*60 || window.StartMinute == window.EndMinute {
		return time.Time{}, false, ""
	}
	for _, dayDelta := range []int{-1, 0} {
		day := localNow.AddDate(0, 0, dayDelta)
		if !window.Weekdays.Includes(day.Weekday()) {
			continue
		}
		start := minuteOnDate(day, window.StartMinute, location)
		endDay := day
		if window.EndMinute < window.StartMinute {
			endDay = day.AddDate(0, 0, 1)
		}
		end := minuteOnDate(endDay, window.EndMinute, location)
		if !localNow.Before(start) && localNow.Before(end) {
			return end.UTC(), true, ReasonWindowBlocked
		}
	}
	return time.Time{}, false, ""
}

func wallTimeIn(value time.Time, location *time.Location) time.Time {
	return time.Date(value.Year(), value.Month(), value.Day(), value.Hour(), value.Minute(), value.Second(), value.Nanosecond(), location)
}

func minuteOnDate(day time.Time, minute int, location *time.Location) time.Time {
	return time.Date(day.Year(), day.Month(), day.Day(), minute/60, minute%60, 0, 0, location)
}
