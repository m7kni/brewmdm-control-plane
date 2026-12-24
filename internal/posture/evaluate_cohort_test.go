package posture

import (
	"testing"
	"time"
)

func TestEvaluateHonoursACohortExceptionAndNamesItsGroup(t *testing.T) {
	subject := Subject{
		LastSeenAt:   seen(time.Hour),
		Observations: []Observation{observed("encrypted", "a", time.Hour, false), observed("firewall", "a", time.Hour, true)},
		Exceptions:   []Exception{{ID: "c1", RuleID: "encryption", Scope: ScopeCohort, GroupID: "g1", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)}},
	}
	verdict := Evaluate(testPolicy, subject, testNow, testLimits)
	if verdict.State != StateCompliant || verdict.Reason != ReasonExcepted {
		t.Fatalf("verdict = %s/%s, want compliant/excepted", verdict.State, verdict.Reason)
	}
	rule := ruleResult(t, verdict, "encryption")
	if rule.State != RuleExcepted || rule.Exception == nil || rule.Exception.Scope != ScopeCohort || rule.Exception.GroupID == nil || *rule.Exception.GroupID != "g1" {
		t.Fatalf("rule = %+v, want a cohort exception naming g1", rule)
	}
	if len(rule.Evidence) != 1 || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed {
		t.Fatalf("an excepted rule must still show what was observed: %+v", rule.Evidence)
	}
}

func TestEvaluateRefusesAnExceptionWithNoKnownScope(t *testing.T) {
	window := func(e Exception) Exception {
		e.RuleID, e.GrantedAt, e.ExpiresAt = "encryption", testNow.Add(-time.Hour), testNow.Add(time.Hour)
		return e
	}
	for name, exception := range map[string]Exception{
		"unknown scope":            window(Exception{ID: "x", Scope: "fleet"}),
		"cohort with no group":     window(Exception{ID: "x", Scope: ScopeCohort}),
		"device naming a group":    window(Exception{ID: "x", Scope: ScopeDevice, GroupID: "g1"}),
		"expired cohort exception": {ID: "x", RuleID: "encryption", Scope: ScopeCohort, GroupID: "g1", GrantedAt: testNow.Add(-2 * time.Hour), ExpiresAt: testNow},
	} {
		t.Run(name, func(t *testing.T) {
			subject := Subject{LastSeenAt: seen(time.Hour), Observations: []Observation{observed("encrypted", "a", time.Hour, false), observed("firewall", "a", time.Hour, true)}, Exceptions: []Exception{exception}}
			verdict := Evaluate(testPolicy, subject, testNow, testLimits)
			if verdict.State != StateNonCompliant || ruleResult(t, verdict, "encryption").Exception != nil {
				t.Fatalf("verdict = %+v, want non-compliant with no exception honoured", verdict)
			}
		})
	}
}

func TestEvaluatePrefersTheDeviceExceptionOnAnEqualExpiry(t *testing.T) {
	expires := testNow.Add(time.Hour)
	subject := Subject{LastSeenAt: seen(time.Hour), Exceptions: []Exception{
		{ID: "a-cohort", RuleID: "encryption", Scope: ScopeCohort, GroupID: "g1", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: expires},
		{ID: "z-device", RuleID: "encryption", Scope: ScopeDevice, GrantedAt: testNow.Add(-time.Hour), ExpiresAt: expires},
	}}
	rule := ruleResult(t, Evaluate(testPolicy, subject, testNow, testLimits), "encryption")
	if rule.Exception == nil || rule.Exception.ID != "z-device" || rule.Exception.Scope != ScopeDevice || rule.Exception.GroupID != nil {
		t.Fatalf("exception = %+v, want the device exception", rule.Exception)
	}
}

// A rule whose inputs could not be read is an evaluation error: never
// compliant, never waived. Every other rule is still evaluated, so a proven
// failure still decides the verdict.
func TestEvaluationErrorMarksOnlyTheUnreadableRules(t *testing.T) {
	excepted := []Exception{{ID: "e1", RuleID: "encryption", Scope: ScopeDevice, GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)}}
	verdict := Evaluate(testPolicy, Subject{LastSeenAt: seen(time.Hour), Exceptions: excepted, EvaluationErrors: []string{"encryption"},
		Observations: []Observation{observed("encrypted", "a", time.Hour, true), observed("firewall", "a", time.Hour, true)}}, testNow, testLimits)
	if verdict.State != StateEvaluationError || verdict.Reason != ReasonEvaluationFailed {
		t.Fatalf("verdict = %s/%s, want evaluation-error/evaluation-failed", verdict.State, verdict.Reason)
	}
	rule := ruleResult(t, verdict, "encryption")
	if rule.State != RuleEvaluationError || rule.Reason != ReasonEvaluationFailed || rule.Exception != nil || len(rule.Evidence) != 1 {
		t.Fatalf("rule = %+v, want an evaluation error, no waiver, the read evidence shown", rule)
	}
	if other := ruleResult(t, verdict, "firewall"); other.State != RuleCompliant {
		t.Fatalf("the readable rule = %+v, want compliant", other)
	}

	// A proven failure on a readable rule still makes the device non-compliant.
	failing := Evaluate(testPolicy, Subject{LastSeenAt: seen(time.Hour), EvaluationErrors: []string{"encryption"},
		Observations: []Observation{observed("firewall", "a", time.Hour, false)}}, testNow, testLimits)
	if failing.State != StateNonCompliant || failing.Reason != ReasonValueMismatch {
		t.Fatalf("failing = %s/%s, want non-compliant/value-mismatch", failing.State, failing.Reason)
	}

	// A readable report that proves the unreadable-input rule fails decides it.
	proven := Evaluate(testPolicy, Subject{LastSeenAt: seen(time.Hour), EvaluationErrors: []string{"encryption"},
		Observations: []Observation{observed("encrypted", "a", time.Hour, false), observed("firewall", "a", time.Hour, true)}}, testNow, testLimits)
	if proven.State != StateNonCompliant || ruleResult(t, proven, "encryption").State != RuleNonCompliant {
		t.Fatalf("proven = %+v, want non-compliant on the readable failing report", proven)
	}

	// Offline beyond the bound is still non-compliant.
	offline := Evaluate(testPolicy, Subject{LastSeenAt: seen(8 * 24 * time.Hour), EvaluationErrors: []string{"encryption", "firewall"}}, testNow, testLimits)
	if offline.State != StateNonCompliant || offline.Reason != ReasonDeviceOffline {
		t.Fatalf("offline = %s/%s, want non-compliant/device-offline", offline.State, offline.Reason)
	}

	// A switched-off rule stays switched off even when its inputs failed.
	switched := testPolicy
	switched.Rules = []Rule{{ID: "encryption", Fact: "encrypted", Expect: ExpectTrue, Collected: true, SwitchedOff: true}, testPolicy.Rules[1]}
	partly := Evaluate(switched, Subject{LastSeenAt: seen(time.Hour), EvaluationErrors: []string{"encryption"}, Observations: []Observation{observed("firewall", "a", time.Hour, true)}}, testNow, testLimits)
	if partly.State != StateCompliant || partly.Reason != ReasonSwitchedOff || ruleResult(t, partly, "encryption").State != RuleSwitchedOff {
		t.Fatalf("partly = %+v, want compliant with the switched-off rule kept", partly)
	}
}

// A rule-level evaluation error ranks below a proven failure and above stale
// and unknown rules.
func TestAggregateRanksEvaluationErrorBetweenFailureAndStale(t *testing.T) {
	last := seen(time.Hour)
	rules := func(states ...RuleState) []RuleResult {
		result := []RuleResult{}
		for _, state := range states {
			result = append(result, RuleResult{State: state, Reason: Reason(state)})
		}
		return result
	}
	cases := []struct {
		states []RuleState
		want   State
	}{
		{[]RuleState{RuleEvaluationError, RuleCompliant}, StateEvaluationError},
		{[]RuleState{RuleEvaluationError, RuleStale, RuleUnknown}, StateEvaluationError},
		{[]RuleState{RuleEvaluationError, RuleNonCompliant}, StateNonCompliant},
		{[]RuleState{RuleEvaluationError, RuleExcepted}, StateEvaluationError},
	}
	for _, c := range cases {
		if state, _ := aggregate(rules(c.states...), last, testNow, testLimits); state != c.want {
			t.Fatalf("aggregate(%v) = %s, want %s", c.states, state, c.want)
		}
	}
}
