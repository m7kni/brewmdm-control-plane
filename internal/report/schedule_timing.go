package report

import (
	"errors"
	"regexp"
	"time"
	_ "time/tzdata" // time zone names validate and resolve the same on every host
)

// ScheduleKind says how a schedule's occurrences are spaced.
type ScheduleKind string

const (
	// ScheduleInterval repeats after a fixed elapsed duration.
	ScheduleInterval ScheduleKind = "interval"
	// ScheduleDaily repeats each day at a local time in a named time zone.
	ScheduleDaily ScheduleKind = "daily"
	// ScheduleWeekly repeats on one local weekday at a local time in a named time zone.
	ScheduleWeekly ScheduleKind = "weekly"
	// ScheduleMonthly repeats on one local day of each month, clamped to its last day.
	ScheduleMonthly ScheduleKind = "monthly"
)

const localTimeLayout = "15:04"

var timeZoneName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*$`)

func (kind ScheduleKind) isLocal() bool {
	return kind == ScheduleDaily || kind == ScheduleWeekly || kind == ScheduleMonthly
}

// ScheduleTiming is the complete recurrence of one schedule. LocalWeekday
// (0 is Sunday) is weekly only and LocalMonthDay (1 to 31) is monthly only.
// A local schedule uses LocalTime and TimeZone and keeps a nominal CadenceSeconds.
type ScheduleTiming struct {
	Kind           ScheduleKind
	CadenceSeconds uint64
	LocalTime      string
	LocalWeekday   *int16
	LocalMonthDay  *int16
	TimeZone       string
}

// nominalCadenceSeconds supplies a positive duration for local schedules.
// It is not used to calculate their next occurrence.
func nominalCadenceSeconds(kind ScheduleKind) uint64 {
	day := uint64(24 * time.Hour / time.Second)
	switch kind {
	case ScheduleWeekly:
		return 7 * day
	case ScheduleMonthly:
		return 30 * day
	default:
		return day
	}
}

func (timing ScheduleTiming) equal(other ScheduleTiming) bool {
	return timing.Kind == other.Kind && timing.CadenceSeconds == other.CadenceSeconds &&
		timing.LocalTime == other.LocalTime && timing.TimeZone == other.TimeZone &&
		sameScheduleDay(timing.LocalWeekday, other.LocalWeekday) && sameScheduleDay(timing.LocalMonthDay, other.LocalMonthDay)
}

func sameScheduleDay(a, b *int16) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// NextOccurrence returns the first occurrence strictly after the given instant.
// It is the only place a next due time is decided: the preview, the saved
// schedule and the durable worker all call it.
//
// A local time skipped by a clock change occurs at the first valid instant
// after the gap. A local time repeated by a clock change occurs once, at the
// first of its two instants.
func NextOccurrence(timing ScheduleTiming, after time.Time) (time.Time, error) {
	if after.IsZero() {
		return time.Time{}, ErrInvalidInput
	}
	after = after.UTC()
	switch timing.Kind {
	case ScheduleInterval:
		cadence, ok := checkedSecondsDuration(timing.CadenceSeconds)
		if !ok || cadence <= 0 || timing.LocalTime != "" || timing.LocalWeekday != nil || timing.LocalMonthDay != nil || timing.TimeZone != "" {
			return time.Time{}, ErrInvalidInput
		}
		return after.Add(cadence), nil
	case ScheduleDaily, ScheduleWeekly, ScheduleMonthly:
	default:
		return time.Time{}, ErrInvalidInput
	}
	weekly := timing.Kind == ScheduleWeekly
	if weekly != (timing.LocalWeekday != nil) || weekly && (*timing.LocalWeekday < 0 || *timing.LocalWeekday > 6) {
		return time.Time{}, ErrInvalidInput
	}
	monthly := timing.Kind == ScheduleMonthly
	if monthly != (timing.LocalMonthDay != nil) || monthly && (*timing.LocalMonthDay < 1 || *timing.LocalMonthDay > 31) {
		return time.Time{}, ErrInvalidInput
	}
	clock, err := time.Parse(localTimeLayout, timing.LocalTime)
	if err != nil || clock.Format(localTimeLayout) != timing.LocalTime {
		return time.Time{}, ErrInvalidInput
	}
	location, err := scheduleLocation(timing.TimeZone)
	if err != nil {
		return time.Time{}, err
	}
	year, month, day := after.In(location).Date()
	if monthly {
		// Check the previous month too: a skipped wall time at month end
		// can resolve to the first instant of this month.
		for offset := -1; offset <= 1; offset++ {
			candidateMonth := month + time.Month(offset)
			lastDay := time.Date(year, candidateMonth+1, 0, 0, 0, 0, 0, time.UTC).Day()
			wall := time.Date(year, candidateMonth, min(int(*timing.LocalMonthDay), lastDay), clock.Hour(), clock.Minute(), 0, 0, time.UTC)
			if instant := localInstant(wall, location); instant.After(after) {
				return instant, nil
			}
		}
		return time.Time{}, ErrInvalidInput
	}
	// The day before covers a skipped local day whose occurrence moved forward;
	// the eighth day covers a weekly time that has already passed today.
	for offset := -1; offset <= 8; offset++ {
		wall := time.Date(year, month, day+offset, clock.Hour(), clock.Minute(), 0, 0, time.UTC)
		if weekly && wall.Weekday() != time.Weekday(*timing.LocalWeekday) {
			continue
		}
		if instant := localInstant(wall, location); instant.After(after) {
			return instant, nil
		}
	}
	return time.Time{}, ErrInvalidInput
}

// scheduleLocation admits an IANA time zone database name. Local is the
// server's own zone, so it is never a schedule setting.
func scheduleLocation(name string) (*time.Location, error) {
	if !timeZoneName.MatchString(name) || name == "Local" || name == "localtime" {
		return nil, ErrInvalidInput
	}
	location, err := time.LoadLocation(name)
	if err != nil {
		return nil, errors.Join(ErrInvalidInput, err)
	}
	return location, nil
}

// localInstant resolves a wall clock reading, carried in UTC fields, in a
// location. It walks the location's offset periods in order, so the first
// period holding the reading wins when it repeats, and the first instant of
// the period that follows a gap stands in for a reading the gap skipped.
func localInstant(wall time.Time, location *time.Location) time.Time {
	cursor := wall.Add(-48 * time.Hour).In(location)
	for {
		start, end := cursor.ZoneBounds()
		_, offset := cursor.Zone()
		instant := wall.Add(-time.Duration(offset) * time.Second)
		if end.IsZero() || instant.Before(end) {
			if !start.IsZero() && instant.Before(start) {
				return start.UTC()
			}
			return instant
		}
		cursor = end
	}
}

// storedTiming carries the timing columns in scheduleTimingColumns order.
type storedTiming struct {
	kind           string
	cadenceSeconds int64
	localTime      *string
	localWeekday   *int16
	localMonthDay  *int16
	timeZone       *string
}

const scheduleTimingColumns = `schedule_kind,cadence_seconds,to_char(local_time,'HH24:MI'),local_weekday,local_month_day,time_zone`

func (stored *storedTiming) targets() []any {
	return []any{&stored.kind, &stored.cadenceSeconds, &stored.localTime, &stored.localWeekday, &stored.localMonthDay, &stored.timeZone}
}

func (stored storedTiming) timing() (ScheduleTiming, bool) {
	cadence, ok := nonnegativeUint64(stored.cadenceSeconds)
	timing := ScheduleTiming{Kind: ScheduleKind(stored.kind), CadenceSeconds: cadence, LocalWeekday: stored.localWeekday, LocalMonthDay: stored.localMonthDay}
	if stored.localTime != nil {
		timing.LocalTime = *stored.localTime
	}
	if stored.timeZone != nil {
		timing.TimeZone = *stored.timeZone
	}
	return timing, ok && cadence > 0
}

// arguments returns the kind, local time, local days and time zone column values.
func (timing ScheduleTiming) arguments() (kind string, localTime *string, localWeekday, localMonthDay *int16, timeZone *string) {
	kind = string(timing.Kind)
	if timing.Kind.isLocal() {
		localTime, localWeekday, localMonthDay, timeZone = &timing.LocalTime, timing.LocalWeekday, timing.LocalMonthDay, &timing.TimeZone
	}
	return kind, localTime, localWeekday, localMonthDay, timeZone
}
