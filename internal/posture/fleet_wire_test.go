package posture

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// What the fleet response leaves out of a device is given by the rest of the
// response: rebuilding each verdict from the encoded response alone gives the
// evaluated one, except for what the device read alone carries (the check
// policies behind each rule and evidence expiry) and evidence times below the second.
func TestFleetResponseGivesBackEveryVerdict(t *testing.T) {
	group, cohort := "11111111-1111-4111-8111-111111111111", Exception{ID: "22222222-2222-4222-8222-222222222222", RuleID: "firewall", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour), Scope: ScopeCohort}
	cohort.GroupID = group
	own := Exception{ID: "33333333-3333-4333-8333-333333333333", RuleID: "system-integrity-protection", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(2 * time.Hour)}
	observations := []Observation{
		{Fact: FactFileVault, Source: SourceSecurityInfo, ObservedAt: testNow.Add(-time.Hour), Valid: true, Value: true},
		{Fact: FactFileVault, Source: SourceDDMStatus, ObservedAt: testNow.Add(-48 * time.Hour), Valid: true},
		{Fact: FactFirewall, Source: SourceSecurityInfo, ObservedAt: testNow.Add(time.Minute)},
	}
	policies := switchSet{}.policies()
	mac, phone := policies[0], policies[1]
	verdicts := []Verdict{
		Evaluate(mac, Subject{LastSeenAt: seen(time.Hour), Observations: observations, Exceptions: []Exception{own, cohort}}, testNow, testLimits),
		Evaluate(mac, Subject{LastSeenAt: seen(time.Hour), Exceptions: []Exception{cohort}}, testNow, testLimits),
		Evaluate(phone, Subject{}, testNow, testLimits),
	}
	view := FleetView{AsOf: testNow, Complete: true, Policies: policies, CohortExceptions: []CohortExceptionRecord{}}
	for _, verdict := range verdicts {
		view.Devices = append(view.Devices, Device{EnrolmentID: "e", Platform: verdict.PolicyID, Verdict: verdict})
	}
	view.CheckPolicies = IndexCheckPolicies(view.Devices, false)
	encoded, err := json.Marshal(NewFleetResponse(view))
	if err != nil {
		t.Fatal(err)
	}
	var got FleetResponse
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	// The cohort's exception is listed once however many devices honoured it.
	if len(got.Devices) != len(verdicts) || len(got.Exceptions) != 2 {
		t.Fatalf("%d devices and exceptions %+v", len(got.Devices), got.Exceptions)
	}
	for i, want := range verdicts {
		sent := got.Devices[i].Verdict
		policy, ok := Policy{}, false
		for _, candidate := range got.Policies {
			if candidate.ID == sent.PolicyID {
				policy, ok = candidate, true
			}
		}
		if !ok {
			t.Fatalf("verdict %d names policy %q", i, sent.PolicyID)
		}
		rebuilt := Verdict{State: sent.State, Reason: sent.Reason, PolicyID: sent.PolicyID, PolicyVersion: policy.Version, EvaluatedAt: got.AsOf, LastSeenAt: sent.LastSeenAt, Rules: []RuleResult{}, AppliedPolicies: []AppliedPolicy{}, PolicyRefs: sent.PolicyRefs}
		for _, rule := range sent.Rules {
			result := RuleResult{RuleID: rule.RuleID, State: rule.State, Reason: rule.Reason, Evidence: []Evidence{}, Sources: []string{}, SourceRefs: []int{}}
			for _, candidate := range policy.Rules {
				if candidate.ID == rule.RuleID {
					result.Fact, result.Expected = candidate.Fact, candidate.Expect
				}
			}
			for _, item := range rule.Evidence {
				result.Evidence = append(result.Evidence, Evidence{Source: item.Source, ObservedAt: item.ObservedAt, AgeSeconds: int64(age(item.ObservedAt, got.AsOf) / time.Second), Observed: item.Observed})
			}
			if rule.Exception != nil {
				exception := got.Exceptions[*rule.Exception]
				result.Exception = &exception
			}
			rebuilt.Rules = append(rebuilt.Rules, result)
		}
		for r := range want.Rules {
			for e := range want.Rules[r].Evidence {
				// Exact expiry is carried by detail and the scoped report/export,
				// not by the compact enrolment-only fleet payload.
				want.Rules[r].Evidence[e].ExpiresAt = nil
			}
		}
		if !reflect.DeepEqual(rebuilt, want) {
			t.Fatalf("verdict %d\n got %+v\nwant %+v", i, rebuilt, want)
		}
	}
	// Below the second, an evidence time is not sent.
	fine := verdicts[0]
	fine.Rules = []RuleResult{{Evidence: []Evidence{{ObservedAt: testNow.Add(123456 * time.Microsecond)}}}}
	if at := NewFleetResponse(FleetView{Devices: []Device{{Verdict: fine}}}).Devices[0].Verdict.Rules[0].Evidence[0].ObservedAt; !at.Equal(testNow.Truncate(time.Second)) {
		t.Fatalf("evidence time = %s", at)
	}
}
