package posture

import (
	"encoding/json"
	"testing"
	"time"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// iosDocument is a typed declarative status document with the two passcode
// items set as given. A nil value leaves the item unreported.
func iosDocument(t *testing.T, at time.Time, present, compliant *string) statusfacts.DeviceFacts {
	t.Helper()
	report := "22222222-2222-4222-8222-222222222222"
	document := statusfacts.Unreported()
	for index, item := range document.Items {
		var raw *string
		switch item.StatusItem {
		case "passcode.is-present":
			raw = present
		case "passcode.is-compliant":
			raw = compliant
		}
		if raw == nil {
			continue
		}
		observed := at
		state := "reported"
		if *raw == "invalid" {
			state, *raw = "invalid", "null"
		}
		document.Items[index] = statusfacts.Item{StatusItem: item.StatusItem, Kind: item.Kind, State: state, ObservedAt: &observed, ReportID: &report, Value: json.RawMessage(*raw)}
	}
	return document
}

func text(value string) *string { return &value }

func TestIOSPolicyMirrorsTheTenantCompliancePoliciesAndNeverInventsAThreshold(t *testing.T) {
	policy, ok := PolicyFor("ios")
	if !ok || policy.ID != "ios" || policy.Platform != "ios" || policy.Version != 2 {
		t.Fatalf("iOS policy = %+v, %v", policy, ok)
	}
	// passcodeRequired and passcodeRequiredType are collected through the
	// declarative passcode status items. securityBlockJailbrokenDevices is not
	// a v1 rule: Managed Device Attestation is not requested or stored. Removing
	// it made this policy version 2. os-current is collected
	// (BMC-0442): the bound OS version against the latest catalogue release less
	// the update delay.
	want := map[string]bool{"passcode-required": true, "passcode-compliance": true, "os-current": true}
	if len(policy.Rules) != len(want) {
		t.Fatalf("iOS rules = %+v", policy.Rules)
	}
	for _, rule := range policy.Rules {
		collected, known := want[rule.ID]
		if !known || rule.Collected != collected || !policy.RuleKnown(rule.ID) || rule.Expect != ExpectTrue {
			t.Fatalf("iOS rule %+v", rule)
		}
	}
	encoded, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	var generic struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(encoded, &generic); err != nil {
		t.Fatal(err)
	}
	// The wire shape is the four rule members plus the Owner switch.
	for _, rule := range generic.Rules {
		if len(rule) != 5 || rule["switchedOff"] != false {
			t.Fatalf("a rule's wire shape changed: %v", rule)
		}
	}
	if MacOSPolicy.RuleKnown("passcode-required") || MacOSPolicy.RuleKnown("passcode-compliance") {
		t.Fatalf("iOS passcode checks leaked into the macOS policy: %+v", MacOSPolicy)
	}
}

func TestIOSObservationsReadOnlyThePasscodeStatusItems(t *testing.T) {
	at := testNow.Add(-2 * time.Hour)
	observations := IOSObservations(iosDocument(t, at, text("true"), text("false")), nil, testNow, testLimits)
	if len(observations) != 2 {
		t.Fatalf("observations = %+v", observations)
	}
	for _, observation := range observations {
		if observation.Source != SourceDDMStatus || !observation.Valid || !observation.ObservedAt.Equal(at) {
			t.Fatalf("observation = %+v", observation)
		}
	}
	if len(IOSObservations(statusfacts.Unreported(), nil, testNow, testLimits)) != 0 {
		t.Fatal("an unreported item became an observation")
	}
	unreadable := IOSObservations(iosDocument(t, at, text("invalid"), text(`"yes"`)), nil, testNow, testLimits)
	if len(unreadable) != 2 {
		t.Fatalf("observations = %+v", unreadable)
	}
	for _, observation := range unreadable {
		if observation.Valid {
			t.Fatalf("an unreadable report became a value: %+v", observation)
		}
	}
}

func TestIOSVerdictsFollowThePasscodeFactsAndNeverPassWithoutOne(t *testing.T) {
	at := testNow.Add(-time.Hour)
	evaluate := func(present, compliant *string, mutate func(*Subject)) Verdict {
		subject := Subject{LastSeenAt: seen(time.Minute), Observations: IOSObservations(iosDocument(t, at, present, compliant), nil, testNow, testLimits)}
		if mutate != nil {
			mutate(&subject)
		}
		return Evaluate(IOSPolicy, subject, testNow, testLimits)
	}
	// A phone with a compliant passcode is still unknown: OS currency has no witness.
	verdict := evaluate(text("true"), text("true"), nil)
	if verdict.State != StateUnknown || verdict.Reason != ReasonFactMissing || verdict.PolicyID != "ios" {
		t.Fatalf("compliant passcode verdict = %s/%s", verdict.State, verdict.Reason)
	}
	for id, want := range map[string]RuleState{"passcode-required": RuleCompliant, "passcode-compliance": RuleCompliant, "os-current": RuleUnknown} {
		if got := ruleResult(t, verdict, id); got.State != want {
			t.Fatalf("%s = %+v", id, got)
		}
	}
	// With no OS version witness, OS currency is a missing fact.
	if got := ruleResult(t, verdict, "os-current"); got.Reason != ReasonFactMissing {
		t.Fatalf("os-current = %+v", got)
	}
	// A failed passcode rule decides the device.
	verdict = evaluate(text("true"), text("false"), nil)
	if verdict.State != StateNonCompliant || verdict.Reason != ReasonValueMismatch || ruleResult(t, verdict, "passcode-compliance").State != RuleNonCompliant {
		t.Fatalf("non-compliant passcode verdict = %s/%s", verdict.State, verdict.Reason)
	}
	verdict = evaluate(text("false"), text("false"), nil)
	if ruleResult(t, verdict, "passcode-required").State != RuleNonCompliant {
		t.Fatalf("no passcode = %+v", ruleResult(t, verdict, "passcode-required"))
	}
	// No report at all is unknown with a missing fact, never a pass.
	verdict = evaluate(nil, nil, nil)
	if rule := ruleResult(t, verdict, "passcode-required"); rule.State != RuleUnknown || rule.Reason != ReasonFactMissing {
		t.Fatalf("unreported passcode = %+v", rule)
	}
	// Reports older than 24 hours are stale.
	old := IOSObservations(iosDocument(t, testNow.Add(-30*time.Hour), text("true"), text("true")), nil, testNow, testLimits)
	verdict = Evaluate(IOSPolicy, Subject{LastSeenAt: seen(time.Minute), Observations: old}, testNow, testLimits)
	if verdict.State != StateStale || ruleResult(t, verdict, "passcode-required").Reason != ReasonFactStale {
		t.Fatalf("stale passcode verdict = %s/%s", verdict.State, verdict.Reason)
	}
	// Offline beyond seven days is non-compliant whatever the facts say.
	verdict = evaluate(text("true"), text("true"), func(subject *Subject) { subject.LastSeenAt = seen(8 * 24 * time.Hour) })
	if verdict.State != StateNonCompliant || verdict.Reason != ReasonDeviceOffline {
		t.Fatalf("offline phone = %s/%s", verdict.State, verdict.Reason)
	}
	// With OS currency unproven, an Owner exception on it is the only way to a
	// compliant phone, and it then carries the excepted reason.
	grant := func(rule string) Exception {
		return Exception{ID: rule, RuleID: rule, GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)}
	}
	verdict = evaluate(text("true"), text("true"), func(subject *Subject) {
		subject.Exceptions = []Exception{grant("os-current")}
	})
	if verdict.State != StateCompliant || verdict.Reason != ReasonExcepted {
		t.Fatalf("excepted phone = %s/%s", verdict.State, verdict.Reason)
	}
}

func TestNotApplicableIsDistinctFromPassingAndFromUnknown(t *testing.T) {
	policy := Policy{ID: "test", Platform: "ios", Version: 1, Rules: []Rule{
		{ID: "serial", Fact: "serial", Expect: ExpectTrue, Collected: true, Gate: &Gate{Family: mdmschema.FamilyCommand, Name: "DeviceInformation", Path: "Queries.QueriesItem.SerialNumber"}},
		{ID: "passcode", Fact: "passcode", Expect: ExpectTrue, Collected: true, Gate: &Gate{Family: mdmschema.FamilyStatusItem, Name: "passcode.is-present"}},
	}}
	enrolment := mdmschema.Target{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	userEnrolment := enrolment
	userEnrolment.Enrollment, userEnrolment.Supervised = "user", false
	if got := NotApplicableRules(policy, enrolment); len(got) != 0 {
		t.Fatalf("a supervised device refused a rule: %v", got)
	}
	got := NotApplicableRules(policy, userEnrolment)
	if len(got) != 1 || got[0] != "serial" {
		t.Fatalf("User Enrollment not-applicable rules = %v, want only the serial number rule", got)
	}
	// A target the schema cannot read never makes a rule not applicable.
	broken := userEnrolment
	broken.Platform = "macos"
	if got := NotApplicableRules(policy, broken); len(got) != 0 {
		t.Fatalf("a contradictory target made rules not applicable: %v", got)
	}
	fresh := []Observation{observed("passcode", "a", time.Hour, true)}
	verdict := Evaluate(policy, Subject{LastSeenAt: seen(time.Minute), Observations: fresh, NotApplicable: got}, testNow, testLimits)
	rule := ruleResult(t, verdict, "serial")
	if rule.State != RuleNotApplicable || rule.Reason != ReasonNotApplicable || rule.Exception != nil {
		t.Fatalf("serial rule = %+v", rule)
	}
	if verdict.State != StateCompliant || verdict.Reason != ReasonSatisfied {
		t.Fatalf("one applicable rule satisfied, one not applicable = %s/%s", verdict.State, verdict.Reason)
	}
	// Not applicable outranks an owner exception: nothing is set aside.
	verdict = Evaluate(policy, Subject{LastSeenAt: seen(time.Minute), Observations: fresh, NotApplicable: got,
		Exceptions: []Exception{{ID: "e", RuleID: "serial", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)}}}, testNow, testLimits)
	if rule := ruleResult(t, verdict, "serial"); rule.State != RuleNotApplicable || verdict.Reason != ReasonSatisfied {
		t.Fatalf("exception on a not-applicable rule: %+v, device reason %s", rule, verdict.Reason)
	}
	// A failed applicable rule still decides the device.
	verdict = Evaluate(policy, Subject{LastSeenAt: seen(time.Minute), Observations: []Observation{observed("passcode", "a", time.Hour, false)}, NotApplicable: got}, testNow, testLimits)
	if verdict.State != StateNonCompliant {
		t.Fatalf("verdict = %s/%s", verdict.State, verdict.Reason)
	}
	// A device with no applicable rule says nothing: it is never compliant.
	verdict = Evaluate(policy, Subject{LastSeenAt: seen(time.Minute), NotApplicable: []string{"serial", "passcode"}}, testNow, testLimits)
	if verdict.State != StateUnknown || verdict.Reason != ReasonNotApplicable {
		t.Fatalf("every rule not applicable = %s/%s", verdict.State, verdict.Reason)
	}
}

// Apple's schema allows both passcode status items on User Enrollment, so no
// collected iOS rule is not-applicable there today. This pins that the rules
// follow the schema rather than assuming it. A rule with no collected fact has
// no gate, so a schema change can never turn an unassessed gap into
// not-applicable.
func TestIOSRulesFollowTheSchemaForUserEnrolment(t *testing.T) {
	for _, family := range []string{"iPhone", "iPad"} {
		target := mdmschema.Target{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: family, Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true}
		for _, rule := range IOSPolicy.Rules {
			if !rule.Collected {
				if rule.Gate != nil {
					t.Fatalf("uncollected iOS rule %s names a schema gate", rule.ID)
				}
				continue
			}
			if rule.Gate == nil {
				t.Fatalf("collected iOS rule %s names no schema gate", rule.ID)
			}
			if err := mdmschema.ValidateKey(rule.Gate.Family, rule.Gate.Name, rule.Gate.Path, target); err != nil {
				t.Fatalf("%s %s: %v", family, rule.ID, err)
			}
		}
		if got := NotApplicableRules(IOSPolicy, target); len(got) != 0 {
			t.Fatalf("%s: not-applicable iOS rules %v", family, got)
		}
	}
}

// The v1 iOS policy is passcode compliance plus OS currency. It carries no
// jailbreak or attestation rule, and no rule that has no collected fact.
func TestIOSPolicyCarriesNoJailbreakOrAttestationRule(t *testing.T) {
	for _, rule := range IOSPolicy.Rules {
		if rule.ID == "jailbreak-blocked" || rule.Fact == "device-not-jailbroken" {
			t.Fatalf("the iOS policy carries a jailbreak rule: %+v", rule)
		}
		if !rule.Collected {
			t.Fatalf("the iOS policy carries a rule with no collected fact: %+v", rule)
		}
	}
}
