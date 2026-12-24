package posture

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

var (
	testNow    = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	testLimits = Limits{FactMaxAge: 24 * time.Hour, OfflineNonCompliant: 7 * 24 * time.Hour}
	testPolicy = Policy{ID: "test", Platform: "test", Version: 3, Rules: []Rule{
		{ID: "encryption", Fact: "encrypted", Expect: ExpectTrue, Collected: true},
		{ID: "firewall", Fact: "firewall", Expect: ExpectTrue, Collected: true},
	}}
)

func seen(ago time.Duration) *time.Time { at := testNow.Add(-ago); return &at }

func observed(fact, source string, ago time.Duration, value bool) Observation {
	return Observation{Fact: fact, Source: source, ObservedAt: testNow.Add(-ago), Valid: true, Value: value}
}

func ruleResult(t *testing.T, verdict Verdict, id string) RuleResult {
	t.Helper()
	for _, rule := range verdict.Rules {
		if rule.RuleID == id {
			return rule
		}
	}
	t.Fatalf("no result for rule %q", id)
	return RuleResult{}
}

func TestEvaluateDistinguishesTheFourDeviceVerdicts(t *testing.T) {
	cases := []struct {
		name    string
		subject Subject
		state   State
		reason  Reason
	}{
		{
			name:    "every rule satisfied by fresh facts",
			subject: Subject{LastSeenAt: seen(time.Hour), Observations: []Observation{observed("encrypted", "a", time.Hour, true), observed("firewall", "a", 2*time.Hour, true)}},
			state:   StateCompliant, reason: ReasonSatisfied,
		},
		{
			name:    "a fresh fact proves a mismatch",
			subject: Subject{LastSeenAt: seen(time.Hour), Observations: []Observation{observed("encrypted", "a", time.Hour, false), observed("firewall", "a", time.Hour, true)}},
			state:   StateNonCompliant, reason: ReasonValueMismatch,
		},
		{
			name:    "a fact older than 24 hours is stale",
			subject: Subject{LastSeenAt: seen(time.Hour), Observations: []Observation{observed("encrypted", "a", 25*time.Hour, true), observed("firewall", "a", time.Hour, true)}},
			state:   StateStale, reason: ReasonFactStale,
		},
		{
			name:    "a missing fact is unknown",
			subject: Subject{LastSeenAt: seen(time.Hour), Observations: []Observation{observed("encrypted", "a", time.Hour, true)}},
			state:   StateUnknown, reason: ReasonFactMissing,
		},
		{
			name:    "a device offline for more than 7 days is non-compliant even with good facts",
			subject: Subject{LastSeenAt: seen(7*24*time.Hour + time.Minute), Observations: []Observation{observed("encrypted", "a", time.Hour, true), observed("firewall", "a", time.Hour, true)}},
			state:   StateNonCompliant, reason: ReasonDeviceOffline,
		},
		{
			name:    "exactly 7 days offline is still within the bound",
			subject: Subject{LastSeenAt: seen(7 * 24 * time.Hour), Observations: []Observation{observed("encrypted", "a", time.Hour, true), observed("firewall", "a", time.Hour, true)}},
			state:   StateCompliant, reason: ReasonSatisfied,
		},
		{
			name:    "a stale rule outranks an unknown one, a failed rule outranks both",
			subject: Subject{LastSeenAt: seen(time.Hour), Observations: []Observation{observed("encrypted", "a", 30*time.Hour, true)}},
			state:   StateStale, reason: ReasonFactStale,
		},
		{
			name:    "never seen is unknown",
			subject: Subject{Observations: []Observation{observed("encrypted", "a", time.Hour, true), observed("firewall", "a", time.Hour, true)}},
			state:   StateUnknown, reason: ReasonNeverSeen,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verdict := Evaluate(testPolicy, tc.subject, testNow, testLimits)
			if verdict.State != tc.state || verdict.Reason != tc.reason {
				t.Fatalf("verdict = %s/%s, want %s/%s", verdict.State, verdict.Reason, tc.state, tc.reason)
			}
			if verdict.PolicyID != "test" || verdict.PolicyVersion != 3 || !verdict.EvaluatedAt.Equal(testNow) || len(verdict.Rules) != 2 {
				t.Fatalf("verdict provenance = %+v", verdict)
			}
		})
	}
}

func TestEvaluateRuleEvidenceNamesSourceAndAge(t *testing.T) {
	verdict := Evaluate(testPolicy, Subject{LastSeenAt: seen(time.Minute), Observations: []Observation{
		observed("encrypted", "b", 3*time.Hour, false),
		{Fact: "firewall", Source: "a", ObservedAt: testNow.Add(-90 * time.Minute)},
	}}, testNow, testLimits)
	encryption := ruleResult(t, verdict, "encryption")
	if encryption.State != RuleNonCompliant || encryption.Reason != ReasonValueMismatch || len(encryption.Evidence) != 1 {
		t.Fatalf("encryption = %+v", encryption)
	}
	evidence := encryption.Evidence[0]
	if evidence.Source != "b" || evidence.AgeSeconds != 3*3600 || evidence.Observed == nil || *evidence.Observed || !evidence.ObservedAt.Equal(testNow.Add(-3*time.Hour)) {
		t.Fatalf("encryption evidence = %+v", evidence)
	}
	firewall := ruleResult(t, verdict, "firewall")
	if firewall.State != RuleUnknown || firewall.Reason != ReasonFactInvalid || len(firewall.Evidence) != 1 || firewall.Evidence[0].Observed != nil || firewall.Evidence[0].AgeSeconds != 5400 {
		t.Fatalf("an unreadable report must be unknown with its evidence: %+v", firewall)
	}
}

func TestEvaluateFreshSourcesThatDisagreeCannotPass(t *testing.T) {
	verdict := Evaluate(testPolicy, Subject{LastSeenAt: seen(time.Minute), Observations: []Observation{
		observed("encrypted", "a", time.Hour, true), observed("encrypted", "b", time.Hour, false), observed("firewall", "a", time.Hour, true),
	}}, testNow, testLimits)
	if rule := ruleResult(t, verdict, "encryption"); rule.State != RuleUnknown || rule.Reason != ReasonSourceConflict || len(rule.Evidence) != 2 {
		t.Fatalf("conflict = %+v", rule)
	}
	if verdict.State != StateUnknown || verdict.Reason != ReasonSourceConflict {
		t.Fatalf("verdict = %s/%s", verdict.State, verdict.Reason)
	}
	// A stale disagreeing source does not conflict with a fresh one: only fresh
	// facts decide.
	verdict = Evaluate(testPolicy, Subject{LastSeenAt: seen(time.Minute), Observations: []Observation{
		observed("encrypted", "a", time.Hour, true), observed("encrypted", "b", 48*time.Hour, false), observed("firewall", "a", time.Hour, true),
	}}, testNow, testLimits)
	if verdict.State != StateCompliant {
		t.Fatalf("a stale contrary source changed a fresh verdict: %s/%s", verdict.State, verdict.Reason)
	}
}

func TestEvaluateDoesNotReviveOlderPassingEvidence(t *testing.T) {
	oldPass := observed("encrypted", "fallback", 2*time.Hour, true)
	oldPass.Current = true
	for _, valid := range []bool{false, true} {
		latest := observed("encrypted", "primary", time.Hour, false)
		latest.Valid, latest.ExpiresAt = valid, seen(time.Minute)
		verdict := Evaluate(testPolicy, Subject{LastSeenAt: seen(time.Minute), Observations: []Observation{oldPass, latest}}, testNow, testLimits)
		if got := ruleResult(t, verdict, "encryption"); got.State == RuleCompliant {
			t.Fatalf("older pass revived after latest observation expired (readable=%t): %+v", valid, got)
		}
	}
}

func TestEvaluateExceptionSetsOneRuleAsideUntilItExpires(t *testing.T) {
	subject := Subject{LastSeenAt: seen(time.Minute), Observations: []Observation{observed("encrypted", "a", time.Hour, false), observed("firewall", "a", time.Hour, true)}}
	subject.Exceptions = []Exception{{ID: "e1", RuleID: "encryption", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)}}
	verdict := Evaluate(testPolicy, subject, testNow, testLimits)
	rule := ruleResult(t, verdict, "encryption")
	if verdict.State != StateCompliant || verdict.Reason != ReasonExcepted || rule.State != RuleExcepted || rule.Reason != ReasonExcepted || rule.Exception == nil || rule.Exception.ID != "e1" || !rule.Exception.ExpiresAt.Equal(testNow.Add(time.Hour)) {
		t.Fatalf("excepted verdict = %s, rule = %+v", verdict.State, rule)
	}
	if len(rule.Evidence) != 1 || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed {
		t.Fatalf("an exception must not hide the observed state: %+v", rule.Evidence)
	}
	for name, exception := range map[string]Exception{
		"expired":         {ID: "e2", RuleID: "encryption", GrantedAt: testNow.Add(-48 * time.Hour), ExpiresAt: testNow},
		"not yet granted": {ID: "e3", RuleID: "encryption", GrantedAt: testNow.Add(time.Minute), ExpiresAt: testNow.Add(time.Hour)},
		"another rule":    {ID: "e4", RuleID: "firewall", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)},
	} {
		subject.Exceptions = []Exception{exception}
		if verdict := Evaluate(testPolicy, subject, testNow, testLimits); verdict.State != StateNonCompliant || ruleResult(t, verdict, "encryption").Exception != nil {
			t.Fatalf("%s exception applied: %s", name, verdict.State)
		}
	}
	// An exception never rescues an offline device.
	subject.LastSeenAt = seen(8 * 24 * time.Hour)
	subject.Exceptions = []Exception{{ID: "e1", RuleID: "encryption", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)}}
	if verdict := Evaluate(testPolicy, subject, testNow, testLimits); verdict.State != StateNonCompliant || verdict.Reason != ReasonDeviceOffline {
		t.Fatalf("offline excepted device = %s/%s", verdict.State, verdict.Reason)
	}
}

func TestEvaluateUncollectedRuleDoesNotBlockCompliance(t *testing.T) {
	unsupported := Rule{ID: "source", Fact: "source", Expect: ExpectTrue, Collected: false}
	policy := Policy{ID: "test", Version: 1, Rules: []Rule{unsupported, testPolicy.Rules[0]}}
	// Even a stray observation or grant cannot turn an unsupported rule into
	// a pass or a waiver. The other rule must prove compliance on its own.
	subject := Subject{
		LastSeenAt:   seen(time.Minute),
		Observations: []Observation{observed("source", "a", time.Minute, true)},
	}
	verdict := Evaluate(policy, subject, testNow, testLimits)
	if verdict.State != StateUnknown || verdict.Reason != ReasonFactMissing {
		t.Errorf("missing required evidence = %s/%s, want unknown/fact-missing", verdict.State, verdict.Reason)
	}
	subject.Observations = append(subject.Observations, observed("encrypted", "a", time.Minute, true))
	verdict = Evaluate(policy, subject, testNow, testLimits)
	if verdict.State != StateCompliant || verdict.Reason != ReasonSatisfied {
		t.Errorf("with required evidence = %s/%s, want compliant/satisfied", verdict.State, verdict.Reason)
	}
	for _, exceptions := range [][]Exception{nil, {{ID: "e1", RuleID: "source", GrantedAt: testNow.Add(-time.Hour), ExpiresAt: testNow.Add(time.Hour)}}} {
		subject.Exceptions = exceptions
		verdict = Evaluate(Policy{ID: policy.ID, Version: policy.Version, Rules: []Rule{unsupported}}, subject, testNow, testLimits)
		rule := ruleResult(t, verdict, "source")
		if verdict.State != StateUnknown || verdict.Reason != ReasonFactNotCollected || rule.State != "unsupported" || rule.Reason != ReasonFactNotCollected || rule.Exception != nil {
			t.Errorf("unsupported-only verdict = %s/%s, rule = %+v", verdict.State, verdict.Reason, rule)
		}
	}
}

func TestMacOSPolicyMirrorsTheTenantCompliancePolicies(t *testing.T) {
	policy, ok := PolicyFor("macos")
	if !ok || policy.Version != 3 {
		t.Fatalf("macOS policy = %+v, %v", policy, ok)
	}
	want := map[string]bool{
		"system-integrity-protection": true, "storage-encryption": true, "firewall": true,
		"os-current": true, "agent-reporting": true, "homebrew-policy-conformance": true,
		"critical-vulnerabilities": true, "homebrew-current": true,
	}
	for _, rule := range policy.Rules {
		// Only the rule that needs an Owner-set minimum release ships off.
		if rule.DefaultOff != (rule.ID == "homebrew-current") {
			t.Fatalf("%s ships off = %v", rule.ID, rule.DefaultOff)
		}
	}
	if len(policy.Rules) != len(want) {
		t.Fatalf("macOS rules = %d, want %d", len(policy.Rules), len(want))
	}
	for _, rule := range policy.Rules {
		collected, known := want[rule.ID]
		if !known || rule.Collected != collected || !policy.RuleKnown(rule.ID) {
			t.Fatalf("macOS rule %+v", rule)
		}
	}
	if _, ok := PolicyFor("watchos"); ok {
		t.Fatal("a policy exists for a platform with no tenant compliance policy")
	}
}

func TestMacOSObservationsReadInventoryAndDeclarativeStatus(t *testing.T) {
	at := testNow.Add(-2 * time.Hour)
	ddmAt := testNow.Add(-30 * time.Hour)
	report := "11111111-1111-4111-8111-111111111111"
	inventory := []InventoryFact{
		{Path: "SecurityInfo/SecurityInfo/SystemIntegrityProtectionEnabled", Value: json.RawMessage(`true`), ObservedAt: at},
		{Path: "SecurityInfo/SecurityInfo/FDE_Enabled", Value: json.RawMessage(`false`), ObservedAt: at},
		{Path: statusfacts.FirewallInventoryPath, Value: json.RawMessage(`{"schemaVersion":1,"state":"reported","settings":{"FirewallEnabled":true}}`), ObservedAt: at},
		{Path: "SecurityInfo/SecurityInfo/AuthenticatedRootVolumeEnabled", Value: json.RawMessage(`true`), ObservedAt: at},
	}
	ddm := statusfacts.Unreported()
	for index, item := range ddm.Items {
		if item.StatusItem == "diskmanagement.filevault.enabled" {
			ddm.Items[index] = statusfacts.Item{StatusItem: item.StatusItem, Kind: item.Kind, State: "reported", ObservedAt: &ddmAt, ReportID: &report, Value: json.RawMessage(`true`)}
		}
	}
	observations := MacOSObservations(inventory, ddm)
	if len(observations) != 4 {
		t.Fatalf("observations = %+v", observations)
	}
	verdict := Evaluate(MacOSPolicy, Subject{LastSeenAt: seen(time.Minute), Observations: observations}, testNow, testLimits)
	if rule := ruleResult(t, verdict, "system-integrity-protection"); rule.State != RuleCompliant {
		t.Fatalf("SIP = %+v", rule)
	}
	// The fresh SecurityInfo report wins over the stale declarative one; the
	// stale one is still shown as evidence.
	if rule := ruleResult(t, verdict, "storage-encryption"); rule.State != RuleNonCompliant || len(rule.Evidence) != 2 {
		t.Fatalf("FileVault = %+v", rule)
	}
	if rule := ruleResult(t, verdict, "firewall"); rule.State != RuleCompliant || rule.Evidence[0].Source != SourceSecurityInfo {
		t.Fatalf("firewall = %+v", rule)
	}
	if verdict.State != StateNonCompliant {
		t.Fatalf("verdict = %s", verdict.State)
	}
}

func TestMacOSObservationsKeepUnreadableReportsInvalid(t *testing.T) {
	at := testNow.Add(-time.Hour)
	ddm := statusfacts.Unreported()
	for index, item := range ddm.Items {
		if item.StatusItem == "diskmanagement.filevault.enabled" {
			ddm.Items[index] = statusfacts.Item{StatusItem: item.StatusItem, Kind: item.Kind, State: "invalid", ObservedAt: &at, Value: json.RawMessage(`null`)}
		}
	}
	observations := MacOSObservations([]InventoryFact{
		{Path: "SecurityInfo/SecurityInfo/SystemIntegrityProtectionEnabled", Value: json.RawMessage(`"yes"`), ObservedAt: at},
		{Path: statusfacts.FirewallInventoryPath, Value: json.RawMessage(`{"schemaVersion":1,"state":"invalid","settings":null}`), ObservedAt: at},
		{Path: statusfacts.FirewallInventoryPath + "x", Value: json.RawMessage(`true`), ObservedAt: at},
	}, ddm)
	if len(observations) != 3 {
		t.Fatalf("observations = %+v", observations)
	}
	for _, observation := range observations {
		if observation.Valid {
			t.Fatalf("an unreadable report became a value: %+v", observation)
		}
	}
	// A reported firewall document without the enabled setting says nothing
	// about whether the firewall is on.
	observations = MacOSObservations([]InventoryFact{{Path: statusfacts.FirewallInventoryPath, Value: json.RawMessage(`{"schemaVersion":1,"state":"reported","settings":{"StealthMode":true}}`), ObservedAt: at}}, statusfacts.Unreported())
	if len(observations) != 1 || observations[0].Valid {
		t.Fatalf("firewall without FirewallEnabled = %+v", observations)
	}
}

func TestEvaluateFreshUnreadableSourceKeepsTheRuleUnknown(t *testing.T) {
	at := testNow.Add(-time.Hour)
	ddm := statusfacts.Unreported()
	for index, item := range ddm.Items {
		if item.StatusItem == "diskmanagement.filevault.enabled" {
			ddm.Items[index] = statusfacts.Item{StatusItem: item.StatusItem, Kind: item.Kind, State: "invalid", ObservedAt: &at, Value: json.RawMessage(`null`)}
		}
	}
	observations := MacOSObservations([]InventoryFact{{Path: "SecurityInfo/SecurityInfo/FDE_Enabled", Value: json.RawMessage(`true`), ObservedAt: at}}, ddm)
	verdict := Evaluate(MacOSPolicy, Subject{LastSeenAt: seen(time.Minute), Observations: observations}, testNow, testLimits)
	rule := ruleResult(t, verdict, "storage-encryption")
	if rule.State != RuleUnknown || rule.Reason != ReasonFactInvalid || len(rule.Evidence) != 2 {
		t.Fatalf("FileVault with a fresh unreadable declarative report = %+v", rule)
	}
	// A stale unreadable report does not hold back a fresh readable one.
	old := testNow.Add(-48 * time.Hour)
	for index, item := range ddm.Items {
		if item.StatusItem == "diskmanagement.filevault.enabled" {
			ddm.Items[index].ObservedAt = &old
		}
	}
	observations = MacOSObservations([]InventoryFact{{Path: "SecurityInfo/SecurityInfo/FDE_Enabled", Value: json.RawMessage(`true`), ObservedAt: at}}, ddm)
	verdict = Evaluate(MacOSPolicy, Subject{LastSeenAt: seen(time.Minute), Observations: observations}, testNow, testLimits)
	if rule := ruleResult(t, verdict, "storage-encryption"); rule.State != RuleCompliant {
		t.Fatalf("FileVault with a stale unreadable declarative report = %+v", rule)
	}
}

func TestEvaluatePlainComplianceHasNoException(t *testing.T) {
	verdict := Evaluate(testPolicy, Subject{LastSeenAt: seen(time.Minute), Observations: []Observation{observed("encrypted", "a", time.Hour, true), observed("firewall", "a", time.Hour, true)}}, testNow, testLimits)
	if verdict.State != StateCompliant || verdict.Reason != ReasonSatisfied {
		t.Fatalf("plain compliance = %s/%s", verdict.State, verdict.Reason)
	}
}
