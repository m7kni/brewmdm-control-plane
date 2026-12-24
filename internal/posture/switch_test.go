package posture

import (
	"testing"
	"time"
)

func switchedOff(policy Policy, ids ...string) Policy {
	off := map[string]bool{}
	for _, id := range ids {
		off[id] = true
	}
	return switchSet{policy.ID: off}.apply(policy)
}

func TestSwitchedOffRuleIsShownAsSuchAndNeverCountsAsCompliantEvidence(t *testing.T) {
	failing := Subject{LastSeenAt: seen(time.Hour), Observations: []Observation{observed("encrypted", "a", time.Hour, true), observed("firewall", "a", time.Hour, false)}}
	// The firewall failure decides the device while the rule is on.
	if verdict := Evaluate(testPolicy, failing, testNow, testLimits); verdict.State != StateNonCompliant {
		t.Fatalf("rule on = %s/%s", verdict.State, verdict.Reason)
	}
	// Switched off, it is shown as switched off with its evidence, and the
	// device is compliant only on the rule still assessed: never plainly.
	verdict := Evaluate(switchedOff(testPolicy, "firewall"), failing, testNow, testLimits)
	rule := ruleResult(t, verdict, "firewall")
	if rule.State != RuleSwitchedOff || rule.Reason != ReasonSwitchedOff || rule.Exception != nil || len(rule.Evidence) != 1 || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed {
		t.Fatalf("switched-off rule = %+v", rule)
	}
	if verdict.State != StateCompliant || verdict.Reason != ReasonSwitchedOff {
		t.Fatalf("one rule switched off = %s/%s, want compliant/switched-off", verdict.State, verdict.Reason)
	}
	// A device whose every rule is switched off assessed nothing: unknown.
	verdict = Evaluate(switchedOff(testPolicy, "firewall", "encryption"), failing, testNow, testLimits)
	if verdict.State != StateUnknown || verdict.Reason != ReasonSwitchedOff {
		t.Fatalf("every rule switched off = %s/%s, want unknown/switched-off", verdict.State, verdict.Reason)
	}
	// Switched off and not applicable together still assess nothing.
	notApplicable := failing
	notApplicable.NotApplicable = []string{"encryption"}
	verdict = Evaluate(switchedOff(testPolicy, "firewall"), notApplicable, testNow, testLimits)
	if verdict.State != StateUnknown || verdict.Reason != ReasonSwitchedOff {
		t.Fatalf("switched off plus not applicable = %s/%s, want unknown/switched-off", verdict.State, verdict.Reason)
	}
	// The policy-wide switch outranks a device's exception and a not-applicable
	// gate on the same rule: the Owner's switch is what every device shows.
	excepted := failing
	excepted.Exceptions = []Exception{{ID: "e", RuleID: "firewall", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)}}
	excepted.NotApplicable = []string{"firewall"}
	if rule := ruleResult(t, Evaluate(switchedOff(testPolicy, "firewall"), excepted, testNow, testLimits), "firewall"); rule.State != RuleSwitchedOff || rule.Exception != nil {
		t.Fatalf("switched-off rule with an exception = %+v", rule)
	}
	// An exception on another rule is the stronger caveat on a compliant device.
	mixed := Subject{LastSeenAt: seen(time.Hour), Observations: []Observation{observed("firewall", "a", time.Hour, true)},
		Exceptions: []Exception{{ID: "e", RuleID: "encryption", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)}}}
	three := Policy{ID: "test", Platform: "test", Version: 1, Rules: append(append([]Rule{}, testPolicy.Rules...), Rule{ID: "password", Fact: "password", Expect: ExpectTrue})}
	if verdict := Evaluate(switchedOff(three, "password"), mixed, testNow, testLimits); verdict.State != StateCompliant || verdict.Reason != ReasonExcepted {
		t.Fatalf("excepted and switched off = %s/%s, want compliant/excepted", verdict.State, verdict.Reason)
	}
	// Offline beyond the bound is still non-compliant whatever is switched off.
	offline := failing
	offline.LastSeenAt = seen(8 * 24 * time.Hour)
	if verdict := Evaluate(switchedOff(testPolicy, "firewall", "encryption"), offline, testNow, testLimits); verdict.State != StateNonCompliant || verdict.Reason != ReasonDeviceOffline {
		t.Fatalf("offline with every rule switched off = %s/%s", verdict.State, verdict.Reason)
	}
	// A rule that ships off is off until a recorded position says otherwise, and
	// a recorded position is what it says whichever way the rule ships.
	shipped := Policy{ID: "test", Platform: "test", Version: 1, Rules: []Rule{{ID: "on", Fact: "on", Collected: true}, {ID: "off", Fact: "off", Collected: true, DefaultOff: true}}}
	for name, tc := range map[string]struct {
		switches switchSet
		on, off  bool
	}{
		"no position recorded": {switchSet{}, false, true},
		"another policy's":     {switchSet{"other": {"on": true, "off": false}}, false, true},
		"both moved":           {switchSet{"test": {"on": true, "off": false}}, true, false},
		"both moved and back":  {switchSet{"test": {"on": false, "off": true}}, false, true},
	} {
		if got := tc.switches.apply(shipped).Rules; got[0].SwitchedOff != tc.on || got[1].SwitchedOff != tc.off {
			t.Fatalf("%s: on-by-default off=%v, off-by-default off=%v", name, got[0].SwitchedOff, got[1].SwitchedOff)
		}
	}
	// Applying switches never changes the package's own policy definitions.
	_ = switchedOff(MacOSPolicy, "firewall")
	for _, rule := range MacOSPolicy.Rules {
		if rule.SwitchedOff {
			t.Fatalf("the macOS policy definition was changed: %+v", rule)
		}
	}
}

func TestIOSCurrencyIsUnknownWithoutEitherInputAndNeverInventsAFloor(t *testing.T) {
	witness := &OSVersionFact{Version: "26.7.1", ObservedAt: testNow.Add(-time.Hour)}
	evaluate := func(observations []Observation, referenceMissing bool) RuleResult {
		subject := Subject{LastSeenAt: seen(time.Minute), Observations: observations}
		if referenceMissing {
			subject.ReferenceMissing = []string{"os-current"}
		}
		return ruleResult(t, Evaluate(IOSPolicy, subject, testNow, testLimits), "os-current")
	}
	if rule := evaluate(OSCurrencyObservation(witness, "26.7"), false); rule.State != RuleCompliant || rule.Evidence[0].Source != SourceOSObservation {
		t.Fatalf("at or above the floor = %+v", rule)
	}
	if rule := evaluate(OSCurrencyObservation(witness, "27.0"), false); rule.State != RuleNonCompliant || rule.Reason != ReasonValueMismatch {
		t.Fatalf("below the floor = %+v", rule)
	}
	if rule := evaluate(OSCurrencyObservation(nil, "27.0"), false); rule.State != RuleUnknown || rule.Reason != ReasonFactMissing {
		t.Fatalf("no OS version = %+v", rule)
	}
	if rule := evaluate(OSCurrencyObservation(&OSVersionFact{Version: "beta", ObservedAt: testNow}, "27.0"), false); rule.State != RuleUnknown || rule.Reason != ReasonFactInvalid {
		t.Fatalf("unreadable OS version = %+v", rule)
	}
	stale := &OSVersionFact{Version: "27.0", ObservedAt: testNow.Add(-48 * time.Hour)}
	if rule := evaluate(OSCurrencyObservation(stale, "27.0"), false); rule.State != RuleStale {
		t.Fatalf("a stale OS version = %+v", rule)
	}
	// No reference (catalogue, delay or hardware): unknown, never a pass,
	// whether or not the OS version is known.
	if rule := evaluate(nil, true); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("no reference = %+v", rule)
	}
	// A switched-off os-current is shown as switched off even with no reference.
	subject := Subject{LastSeenAt: seen(time.Minute), ReferenceMissing: []string{"os-current"}}
	if rule := ruleResult(t, Evaluate(switchedOff(IOSPolicy, "os-current"), subject, testNow, testLimits), "os-current"); rule.State != RuleSwitchedOff {
		t.Fatalf("switched-off os-current with no reference = %+v", rule)
	}
}
