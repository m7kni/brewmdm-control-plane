package migrationwave

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Every rule of the status table, in its order. Each case also matches at
// least one later rule where it can, so a rule moved down the order fails here.
func TestDeriveFollowsTheStatusTable(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	at := func(hours int) *time.Time {
		moment := now.Add(time.Duration(hours) * time.Hour)
		return &moment
	}
	complete := source{now: now, connected: true, listingComplete: true, linkageComplete: true, overdueGrace: 24 * time.Hour}
	enrolled := func(bridge bool, setup Setup) enrolmentFacts {
		return enrolmentFacts{id: uuid.New(), movedAt: now, bridge: bridge, setup: setup}
	}
	apple := func(change func(*orgFacts)) []orgFacts {
		record := orgFacts{id: "device", family: "Mac", capable: true, observedAt: at(-2)}
		if change != nil {
			change(&record)
		}
		return []orgFacts{record}
	}
	failedAtApple := apple(func(a *orgFacts) { a.status = "FAILED"; a.deadline = at(-72) })
	refusal := &refusalFacts{stage: "enroll", cause: "device-not-assigned", at: now.Add(-time.Hour)}
	for _, test := range []struct {
		name   string
		facts  facts
		source source
		state  State
		reason Reason
		flags  []Flag
	}{
		{"1 two enrolments with one serial", facts{enrolments: []enrolmentFacts{enrolled(true, SetupReady), enrolled(false, "")}}, complete, "failed", "several-enrolments", nil},
		{"2 managed migration", facts{enrolments: []enrolmentFacts{enrolled(true, SetupHeld)}, org: failedAtApple}, complete, "moved", "managed-migration", nil},
		{"3 automated enrolment", facts{enrolments: []enrolmentFacts{enrolled(true, "")}, org: failedAtApple}, complete, "moved", "automated-enrolment", nil},
		{"4 enrolled by hand", facts{enrolments: []enrolmentFacts{enrolled(false, "")}, org: failedAtApple}, complete, "moved", "enrolled-by-hand", nil},
		{"4 enrolled by hand although Apple lists it here", facts{enrolments: []enrolmentFacts{enrolled(false, "")}, org: apple(func(a *orgFacts) { a.linkedHere = true })}, complete, "moved", "enrolled-by-hand", []Flag{"expected-automated"}},
		{"5 Apple reports a failure", facts{org: failedAtApple, refusal: refusal}, complete, "failed", "apple-reported-failure", nil},
		{"6 enrolment refused since the device was added", facts{addedAt: now.Add(-2 * time.Hour), org: apple(nil), refusal: refusal, activity: &activityFacts{outcome: "refused", at: now}}, complete, "failed", "enrolment-refused", nil},
		{"6 an older refusal is history", facts{addedAt: now, org: apple(nil), refusal: refusal}, complete, "waiting", "not-scheduled", nil},
		{"7 Apple refused a newer request", facts{org: apple(nil), activity: &activityFacts{outcome: "refused", cause: "conflict", at: now}, ade: &adeFacts{assignment: "FAILED"}}, complete, "failed", "apple-refused-request", nil},
		{"7 a refusal before the last read is history", facts{org: apple(nil), activity: &activityFacts{outcome: "refused", at: now.Add(-3 * time.Hour)}}, complete, "waiting", "not-scheduled", nil},
		{"8 a newer request has no known outcome", facts{org: apple(nil), activity: &activityFacts{outcome: "unknown", at: now}, ade: &adeFacts{assignment: "FAILED"}}, complete, "failed", "apple-request-unconfirmed", nil},
		{"8 a newer request is still pending", facts{org: apple(nil), activity: &activityFacts{outcome: "pending", at: now}}, complete, "failed", "apple-request-unconfirmed", nil},
		{"8 a newer accepted request is not a failure", facts{org: apple(nil), activity: &activityFacts{outcome: "submitted", at: now}}, complete, "waiting", "not-scheduled", nil},
		{"9 profile assignment failed", facts{org: apple(func(a *orgFacts) { a.deadline = at(-72) }), ade: &adeFacts{assignment: "NOT_ACCESSIBLE"}}, complete, "failed", "profile-assignment-failed", nil},
		{"10 deadline passed beyond the grace", facts{org: apple(func(a *orgFacts) { a.deadline = at(-25); a.status = "STARTED" })}, complete, "failed", "deadline-passed", nil},
		{"10 a deadline within the grace still counts", facts{org: apple(func(a *orgFacts) { a.deadline = at(-24) })}, complete, "waiting", "scheduled", nil},
		{"11 Apple Business not connected", facts{org: apple(nil)}, source{now: now, listingComplete: true, linkageComplete: true}, "waiting", "apple-state-unknown", nil},
		{"11 no complete listing", facts{}, source{now: now, connected: true}, "waiting", "apple-state-unknown", nil},
		{"11 no detail read yet", facts{org: apple(func(a *orgFacts) { a.observedAt = nil })}, complete, "waiting", "apple-state-unknown", nil},
		{"11 Apple lists the serial twice", facts{org: append(apple(nil), apple(nil)...)}, complete, "waiting", "apple-state-unknown", nil},
		{"12 not in Apple Business", facts{}, complete, "waiting", "not-in-apple-business", nil},
		{"12 not in Apple Business with the agent installed", facts{agent: true}, complete, "waiting", "not-in-apple-business", []Flag{"agent-installed"}},
		{"13 migrating", facts{org: apple(func(a *orgFacts) { a.status = "STARTED"; a.deadline = at(48) })}, complete, "waiting", "migrating", nil},
		{"14 requested", facts{org: apple(func(a *orgFacts) { a.status = "REQUESTED"; a.linkedHere = true })}, complete, "waiting", "scheduled", nil},
		{"14 a deadline without a status", facts{org: apple(func(a *orgFacts) { a.deadline = at(48); a.linkedHere = true })}, complete, "waiting", "scheduled", nil},
		{"15 assigned here with no enrolment profile", facts{org: apple(func(a *orgFacts) { a.linkedHere = true }), ade: &adeFacts{}}, complete, "waiting", "no-enrolment-profile", nil},
		{"16 assigned here", facts{org: apple(func(a *orgFacts) { a.linkedHere = true; a.capable = false }), ade: &adeFacts{profile: "PROFILE"}}, complete, "waiting", "assigned-awaiting-enrolment", nil},
		{"16 assigned here although Apple did not say it can migrate", facts{org: apple(func(a *orgFacts) { a.linkedHere = true; a.capable, a.capabilityUnknown = false, true })}, complete, "waiting", "assigned-awaiting-enrolment", nil},
		{"17 Apple did not say whether it can migrate", facts{org: apple(func(a *orgFacts) { a.capable, a.capabilityUnknown = false, true })}, complete, "waiting", "apple-state-unknown", nil},
		{"17 not eligible", facts{org: apple(func(a *orgFacts) { a.capable = false })}, complete, "waiting", "not-eligible-for-managed-migration", nil},
		{"18 not scheduled", facts{org: apple(nil)}, complete, "waiting", "not-scheduled", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			reason, flags := derive(test.facts, test.source)
			if reason != test.reason || StateOf(reason) != test.state || !slices.Equal(flags, test.flags) {
				t.Fatalf("derive = %s %s %v, want %s %s %v", StateOf(reason), reason, flags, test.state, test.reason, test.flags)
			}
		})
	}
}

func TestScheduleObstacles(t *testing.T) {
	t.Parallel()
	now := time.Now()
	read := now.Add(-time.Hour)
	complete := source{now: now, connected: true, listingComplete: true, linkageComplete: true}
	free := orgFacts{family: "iPad", capable: true, observedAt: &read}
	asked := func(outcome string, ago time.Duration) facts {
		return facts{org: []orgFacts{free}, activity: &activityFacts{outcome: outcome, at: now.Add(-ago)}}
	}
	with := func(change func(*orgFacts)) facts {
		record := free
		change(&record)
		return facts{org: []orgFacts{record}}
	}
	for name, test := range map[string]struct {
		facts  facts
		source source
		want   ScheduleObstacle
	}{
		"free":                        {facts{org: []orgFacts{free}}, complete, ""},
		"after an earlier success":    {with(func(a *orgFacts) { a.status = "SUCCESS" }), complete, ""},
		"after a failure":             {with(func(a *orgFacts) { a.status = "FAILED" }), complete, ""},
		"no complete linkage":         {facts{org: []orgFacts{free}}, source{now: now, connected: true, listingComplete: true}, "apple-state-unknown"},
		"absent":                      {facts{}, complete, "not-in-apple-business"},
		"requested":                   {with(func(a *orgFacts) { a.status = "REQUESTED"; a.linkedHere = true }), complete, "migration-pending"},
		"asked since the last read":   {asked("submitted", time.Minute), complete, "already-requested"},
		"asked before the last read":  {asked("submitted", 2*time.Hour), complete, ""},
		"refused since the last read": {asked("refused", time.Minute), complete, "already-requested"},
		"left pending long ago":       {asked("pending", 2*time.Hour), complete, ""},
		"already here":                {with(func(a *orgFacts) { a.linkedHere = true }), complete, "assigned-here"},
		"not capable":                 {with(func(a *orgFacts) { a.capable = false }), complete, "not-eligible-for-managed-migration"},
		"another product":             {with(func(a *orgFacts) { a.family = "AppleTV" }), complete, "not-eligible-for-managed-migration"},
	} {
		if got := scheduleObstacle(test.facts, test.source); got != test.want {
			t.Errorf("%s: obstacle = %q, want %q", name, got, test.want)
		}
	}
	// A request still on its way is not settled by a read made meanwhile.
	meanwhile := free
	meanwhile.observedAt = &now
	if got := scheduleObstacle(facts{org: []orgFacts{meanwhile}, activity: &activityFacts{outcome: "pending", at: now.Add(-time.Minute)}}, complete); got != ObstacleAlreadyRequested {
		t.Errorf("read while a request is on its way: obstacle = %q, want %q", got, ObstacleAlreadyRequested)
	}
}

func TestManageObstacles(t *testing.T) {
	t.Parallel()
	now := time.Now()
	complete := source{now: now, connected: true, listingComplete: true, linkageComplete: true}
	for name, test := range map[string]struct {
		org  orgFacts
		want ScheduleObstacle
	}{
		"requested":            {orgFacts{family: "Mac", status: "REQUESTED", linkedHere: true}, ""},
		"started":              {orgFacts{family: "iPhone", status: "STARTED", linkedHere: true}, ""},
		"to another service":   {orgFacts{family: "Mac", status: "REQUESTED"}, "no-pending-migration"},
		"finished":             {orgFacts{family: "Mac", status: "SUCCESS", linkedHere: true}, "no-pending-migration"},
		"assigned, no request": {orgFacts{family: "Mac", linkedHere: true}, "no-pending-migration"},
		"another product":      {orgFacts{family: "AppleTV", status: "REQUESTED", linkedHere: true}, "not-eligible-for-managed-migration"},
	} {
		test.org.observedAt = &now
		if got := manageObstacle(facts{org: []orgFacts{test.org}}, complete); got != test.want {
			t.Errorf("%s: obstacle = %q, want %q", name, got, test.want)
		}
	}
}
