package report

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func weekdayOf(day time.Weekday) *int16 {
	value := int16(day) // #nosec G115 -- a weekday is 0 to 6.
	return &value
}

func utcInstant(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.UTC()
}

func TestNextOccurrenceKeepsLocalTimeAcrossClockChanges(t *testing.T) {
	daily := func(clock, zone string) ScheduleTiming {
		return ScheduleTiming{Kind: ScheduleDaily, CadenceSeconds: nominalCadenceSeconds(ScheduleDaily), LocalTime: clock, TimeZone: zone}
	}
	weekly := func(day time.Weekday, clock, zone string) ScheduleTiming {
		return ScheduleTiming{Kind: ScheduleWeekly, CadenceSeconds: nominalCadenceSeconds(ScheduleWeekly), LocalTime: clock, LocalWeekday: weekdayOf(day), TimeZone: zone}
	}
	for name, test := range map[string]struct {
		timing ScheduleTiming
		after  string
		want   []string
	}{
		"daily 09:00 keeps its local time through spring": {daily("09:00", "Europe/London"), "2025-03-28T12:00:00Z",
			[]string{"2025-03-29T09:00:00Z", "2025-03-30T08:00:00Z", "2025-03-31T08:00:00Z"}},
		"daily 09:00 keeps its local time through autumn": {daily("09:00", "Europe/London"), "2025-10-24T12:00:00Z",
			[]string{"2025-10-25T08:00:00Z", "2025-10-26T09:00:00Z", "2025-10-27T09:00:00Z"}},
		"a skipped time runs at the first instant after the gap": {daily("01:30", "Europe/London"), "2025-03-29T00:00:00Z",
			[]string{"2025-03-29T01:30:00Z", "2025-03-30T01:00:00Z", "2025-03-31T00:30:00Z"}},
		"the last skipped minute runs at the same instant": {daily("01:59", "Europe/London"), "2025-03-29T12:00:00Z",
			[]string{"2025-03-30T01:00:00Z", "2025-03-31T00:59:00Z"}},
		"the first minute after the gap is not skipped": {daily("02:00", "Europe/London"), "2025-03-29T12:00:00Z",
			[]string{"2025-03-30T01:00:00Z", "2025-03-31T01:00:00Z"}},
		"a repeated time runs once, at the first": {daily("01:30", "Europe/London"), "2025-10-25T12:00:00Z",
			[]string{"2025-10-26T00:30:00Z", "2025-10-27T01:30:00Z"}},
		"between the two repeats the next run is the next day": {daily("01:30", "Europe/London"), "2025-10-26T01:00:00Z",
			[]string{"2025-10-27T01:30:00Z"}},
		"a skipped time west of Greenwich": {daily("02:30", "America/New_York"), "2025-03-08T12:00:00Z",
			[]string{"2025-03-09T07:00:00Z", "2025-03-10T06:30:00Z"}},
		"a repeated time west of Greenwich": {daily("01:30", "America/New_York"), "2025-11-01T12:00:00Z",
			[]string{"2025-11-02T05:30:00Z", "2025-11-03T06:30:00Z"}},
		"a half hour gap": {daily("02:15", "Australia/Lord_Howe"), "2025-10-04T00:00:00Z",
			[]string{"2025-10-04T15:30:00Z", "2025-10-05T15:15:00Z"}},
		"a skipped calendar day runs when the next one starts": {daily("09:00", "Pacific/Apia"), "2011-12-29T20:00:00Z",
			[]string{"2011-12-30T10:00:00Z", "2011-12-30T19:00:00Z"}},
		"weekly Monday 09:00 through spring": {weekly(time.Monday, "09:00", "Europe/London"), "2025-03-24T09:00:00Z",
			[]string{"2025-03-31T08:00:00Z", "2025-04-07T08:00:00Z"}},
		"weekly Monday 09:00 through autumn": {weekly(time.Monday, "09:00", "Europe/London"), "2025-10-20T08:00:00Z",
			[]string{"2025-10-27T09:00:00Z", "2025-11-03T09:00:00Z"}},
		"weekly on the skipped time": {weekly(time.Sunday, "01:30", "Europe/London"), "2025-03-23T01:30:00Z",
			[]string{"2025-03-30T01:00:00Z", "2025-04-06T00:30:00Z"}},
		"weekly on the repeated time": {weekly(time.Sunday, "01:30", "Europe/London"), "2025-10-19T00:30:00Z",
			[]string{"2025-10-26T00:30:00Z", "2025-11-02T01:30:00Z"}},
		"weekly earlier the same day": {weekly(time.Wednesday, "09:00", "UTC"), "2025-06-04T08:59:59Z",
			[]string{"2025-06-04T09:00:00Z", "2025-06-11T09:00:00Z"}},
		"the weekday is the local one": {weekly(time.Monday, "00:30", "Pacific/Auckland"), "2025-06-01T00:00:00Z",
			[]string{"2025-06-01T12:30:00Z", "2025-06-08T12:30:00Z"}},
		"interval is elapsed time": {ScheduleTiming{Kind: ScheduleInterval, CadenceSeconds: 86400}, "2025-03-29T09:00:00Z",
			[]string{"2025-03-30T09:00:00Z", "2025-03-31T09:00:00Z"}},
	} {
		t.Run(name, func(t *testing.T) {
			at := utcInstant(t, test.after)
			for _, want := range test.want {
				next, err := NextOccurrence(test.timing, at)
				if err != nil || !next.Equal(utcInstant(t, want)) || next.Location() != time.UTC {
					t.Fatalf("NextOccurrence after %s = %s, %v; want %s", at, next, err, want)
				}
				at = next
			}
		})
	}
}

// Every zone gives each local date exactly one occurrence, whatever its clock
// does that year.
func TestNextOccurrenceRunsOncePerLocalDate(t *testing.T) {
	for _, zone := range []string{"UTC", "Europe/London", "America/New_York", "America/St_Johns", "Australia/Lord_Howe", "Africa/Cairo", "America/Santiago", "Asia/Kathmandu", "Africa/Casablanca"} {
		location, err := time.LoadLocation(zone)
		if err != nil {
			t.Fatal(err)
		}
		for _, clock := range []string{"00:00", "00:30", "01:30", "02:00", "02:30", "03:00", "23:59"} {
			timing := ScheduleTiming{Kind: ScheduleDaily, CadenceSeconds: nominalCadenceSeconds(ScheduleDaily), LocalTime: clock, TimeZone: zone}
			at := time.Date(2024, time.December, 31, 23, 59, 59, 0, location)
			for day := 1; day <= 365; day++ {
				next, err := NextOccurrence(timing, at)
				if err != nil || !next.After(at) {
					t.Fatalf("%s %s: next after %s = %s, %v", zone, clock, at, next, err)
				}
				year, month, date := next.In(location).Date()
				if want := time.Date(2025, time.January, day, 0, 0, 0, 0, time.UTC); !time.Date(year, month, date, 0, 0, 0, 0, time.UTC).Equal(want) {
					t.Fatalf("%s %s: occurrence %d is on %s, want %s", zone, clock, day, next.In(location), want.Format(time.DateOnly))
				}
				at = next
			}
		}
	}
}

func TestNextOccurrenceRefusesIncompleteOrUnknownTimings(t *testing.T) {
	seven, negative := int16(7), int16(-1)
	for name, timing := range map[string]ScheduleTiming{
		"unknown kind":            {Kind: "yearly", LocalTime: "09:00", TimeZone: "UTC"},
		"interval without length": {Kind: ScheduleInterval},
		"interval with a zone":    {Kind: ScheduleInterval, CadenceSeconds: 3600, TimeZone: "UTC"},
		"interval with a time":    {Kind: ScheduleInterval, CadenceSeconds: 3600, LocalTime: "09:00"},
		"interval with a day":     {Kind: ScheduleInterval, CadenceSeconds: 3600, LocalWeekday: weekdayOf(time.Monday)},
		"daily without a time":    {Kind: ScheduleDaily, TimeZone: "UTC"},
		"daily without a zone":    {Kind: ScheduleDaily, LocalTime: "09:00"},
		"daily with a day":        {Kind: ScheduleDaily, LocalTime: "09:00", TimeZone: "UTC", LocalWeekday: weekdayOf(time.Monday)},
		"weekly without a day":    {Kind: ScheduleWeekly, LocalTime: "09:00", TimeZone: "UTC"},
		"weekday above Saturday":  {Kind: ScheduleWeekly, LocalTime: "09:00", TimeZone: "UTC", LocalWeekday: &seven},
		"weekday below Sunday":    {Kind: ScheduleWeekly, LocalTime: "09:00", TimeZone: "UTC", LocalWeekday: &negative},
		"one digit hour":          {Kind: ScheduleDaily, LocalTime: "9:00", TimeZone: "UTC"},
		"end of day hour":         {Kind: ScheduleDaily, LocalTime: "24:00", TimeZone: "UTC"},
		"seconds":                 {Kind: ScheduleDaily, LocalTime: "09:00:30", TimeZone: "UTC"},
		"unknown zone":            {Kind: ScheduleDaily, LocalTime: "09:00", TimeZone: "Mars/Olympus_Mons"},
		"the server's zone":       {Kind: ScheduleDaily, LocalTime: "09:00", TimeZone: "Local"},
		"the host's zone file":    {Kind: ScheduleDaily, LocalTime: "09:00", TimeZone: "localtime"},
		"a path":                  {Kind: ScheduleDaily, LocalTime: "09:00", TimeZone: "../UTC"},
	} {
		t.Run(name, func(t *testing.T) {
			if next, err := NextOccurrence(timing, time.Now()); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("NextOccurrence = %s, %v; want invalid input", next, err)
			}
		})
	}
}

func TestScheduleTimingHTTPQueryIsClosed(t *testing.T) {
	read := func(query url.Values) (ScheduleTiming, bool) {
		return scheduleTimingHTTPQuery(httptest.NewRequest("GET", "/api/v1/report-schedules/next-run?"+query.Encode(), nil))
	}
	weekly := url.Values{"scheduleKind": {"weekly"}, "localTime": {"09:00"}, "localWeekday": {"1"}, "timeZone": {"Europe/London"}}
	timing, ok := read(weekly)
	if !ok || !timing.equal(ScheduleTiming{Kind: ScheduleWeekly, CadenceSeconds: 604800, LocalTime: "09:00", LocalWeekday: weekdayOf(time.Monday), TimeZone: "Europe/London"}) {
		t.Fatalf("weekly query = %#v, %v", timing, ok)
	}
	for name, change := range map[string]url.Values{
		"unknown key":      {"cadenceSeconds": {"60"}},
		"repeated key":     {"localTime": {"09:00", "10:00"}},
		"interval":         {"scheduleKind": {"interval"}},
		"padded weekday":   {"localWeekday": {"01"}},
		"unparsed weekday": {"localWeekday": {"Monday"}},
	} {
		query := url.Values{}
		for key, values := range weekly {
			query[key] = values
		}
		for key, values := range change {
			query[key] = values
		}
		if _, ok := read(query); ok {
			t.Errorf("%s was accepted", name)
		}
	}
}
