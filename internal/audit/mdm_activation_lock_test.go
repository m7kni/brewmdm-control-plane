package audit_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// A request has exactly one authority. The enrolment setting's names no person
// (#4378), and a person's never names the setting.
func TestMDMActivationLockAttemptHasExactlyOneAuthority(t *testing.T) {
	at := time.Date(2026, time.December, 22, 9, 0, 0, 0, time.UTC)
	base := audit.MDMActivationLockAttempt{Code: uuid.New(), Confirmation: uuid.New(), Credential: uuid.New()}
	for name, tc := range map[string]struct {
		change  func(*audit.MDMActivationLockAttempt)
		person  bool
		settled bool
		want    bool
	}{
		"setting admits":                   {change: func(a *audit.MDMActivationLockAttempt) { a.SettingRevision = 3 }, want: true},
		"setting with an actor":            {change: func(a *audit.MDMActivationLockAttempt) { a.SettingRevision = 3 }, person: true},
		"setting with a session":           {change: func(a *audit.MDMActivationLockAttempt) { a.SettingRevision, a.Session = 3, uuid.New() }},
		"setting with an agent credential": {change: func(a *audit.MDMActivationLockAttempt) { a.SettingRevision, a.Agent, a.Use = 3, uuid.New(), uuid.New() }},
		"setting retries":                  {change: func(a *audit.MDMActivationLockAttempt) { a.SettingRevision, a.Previous = 3, uuid.New() }},
		"negative revision":                {change: func(a *audit.MDMActivationLockAttempt) { a.SettingRevision = -1 }},
		"person admits":                    {change: func(a *audit.MDMActivationLockAttempt) { a.Session = uuid.New() }, person: true, want: true},
		"nobody admits":                    {change: func(a *audit.MDMActivationLockAttempt) { a.Session = uuid.New() }},
		"setting settles": {change: func(a *audit.MDMActivationLockAttempt) {
			a.SettingRevision, a.Outcome, a.Response = 3, "enabled", "SUCCESS"
		}, settled: true, want: true},
		"setting settles with an actor": {change: func(a *audit.MDMActivationLockAttempt) {
			a.SettingRevision, a.Outcome, a.Response = 3, "enabled", "SUCCESS"
		}, person: true, settled: true},
		"setting settles a request that was not sent": {change: func(a *audit.MDMActivationLockAttempt) {
			a.SettingRevision, a.Outcome, a.Cause = 3, "unknown", "not-sent"
		}, settled: true, want: true},
		"a refusal that was not sent": {change: func(a *audit.MDMActivationLockAttempt) {
			a.SettingRevision, a.Outcome, a.Cause = 3, "refused", "not-sent"
		}, settled: true},
		"nobody settles":    {change: func(a *audit.MDMActivationLockAttempt) { a.Outcome, a.Response = "enabled", "SUCCESS" }, settled: true},
		"server interrupts": {change: func(a *audit.MDMActivationLockAttempt) { a.Outcome, a.Cause = "unknown", "interrupted" }, settled: true, want: true},
		"setting interrupts": {change: func(a *audit.MDMActivationLockAttempt) {
			a.SettingRevision, a.Outcome, a.Cause = 3, "unknown", "interrupted"
		}, settled: true},
	} {
		attempt, actor, event := base, uuid.Nil, audit.MDMActivationLockServerCodeAdmitted
		tc.change(&attempt)
		if tc.person {
			actor = uuid.New()
		}
		if tc.settled {
			event = audit.MDMActivationLockServerCodeSettled
		}
		if _, err := attempt.Entry(event, actor, uuid.New(), at); (err == nil) != tc.want {
			t.Errorf("%s: %v, want accepted=%v", name, err, tc.want)
		}
	}
}
