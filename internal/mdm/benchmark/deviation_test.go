package benchmark

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

var (
	reportNow    = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	reportLimits = posture.Limits{FactMaxAge: 24 * time.Hour, OfflineNonCompliant: 7 * 24 * time.Hour}
)

const enrolment = "00000000-0000-4000-8000-000000000001"

func observation(fact, source string, age time.Duration, value bool) posture.Observation {
	return posture.Observation{Fact: fact, Source: source, ObservedAt: reportNow.Add(-age), Valid: true, Value: value}
}

// evaluated runs the real macOS policy through the real evaluator.
func evaluated(subject posture.Subject) *posture.Device {
	seen := reportNow.Add(-time.Hour)
	subject.LastSeenAt = &seen
	version := "27.0"
	return &posture.Device{EnrolmentID: enrolment, Platform: "macos", OSVersion: &version, AuthenticatedOSVersion: &version, Verdict: posture.Evaluate(posture.MacOSPolicy, subject, reportNow, reportLimits)}
}

func ruleReport(t *testing.T, report Report, id string) RuleReport {
	t.Helper()
	for _, rule := range report.Rules {
		if rule.ID == id {
			return rule
		}
	}
	t.Fatalf("no report for %s", id)
	return RuleReport{}
}

// A deviation is the posture result itself: the benchmark report shows the
// evaluator's state, reason and evidence for the bound rule and invents no
// state of its own. The unsupported rule stays a coverage gap.
func TestReportShowsTheEvaluatorResultForEachBoundRule(t *testing.T) {
	revision := fixtureRevision(t)
	sip := observation(posture.FactSystemIntegrityProtection, posture.SourceSecurityInfo, time.Hour, true)
	cases := map[string]struct {
		firewall []posture.Observation
		state    posture.RuleState
		reason   posture.Reason
		evidence int
	}{
		"fresh mismatch": {[]posture.Observation{observation(posture.FactFirewall, posture.SourceSecurityInfo, time.Hour, false)}, posture.RuleNonCompliant, posture.ReasonValueMismatch, 1},
		"fresh match":    {[]posture.Observation{observation(posture.FactFirewall, posture.SourceSecurityInfo, time.Hour, true)}, posture.RuleCompliant, posture.ReasonSatisfied, 1},
		"stale":          {[]posture.Observation{observation(posture.FactFirewall, posture.SourceSecurityInfo, 25*time.Hour, true)}, posture.RuleStale, posture.ReasonFactStale, 1},
		"absent":         {nil, posture.RuleUnknown, posture.ReasonFactMissing, 0},
		"conflicting": {[]posture.Observation{
			observation(posture.FactFirewall, posture.SourceSecurityInfo, time.Hour, true),
			observation(posture.FactFirewall, posture.SourceDDMStatus, time.Hour, false),
		}, posture.RuleUnknown, posture.ReasonSourceConflict, 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			device := evaluated(posture.Subject{Observations: append([]posture.Observation{sip}, tc.firewall...)})
			report := revision.Report(enrolment, device)
			if report.Revision != reviewedRevision1 || report.EnrolmentID != enrolment || len(report.Rules) != 3 {
				t.Fatalf("report = %+v", report)
			}
			firewall := ruleReport(t, report, firewallRule)
			if firewall.Evidence != EvidenceVerdict || firewall.Result == nil || firewall.Result.State != tc.state || firewall.Result.Reason != tc.reason || len(firewall.Result.Evidence) != tc.evidence {
				t.Fatalf("firewall = %+v, want %s/%s with %d observations", firewall.Result, tc.state, tc.reason, tc.evidence)
			}
			if firewall.Disposition != Enforceable || firewall.Posture == nil || firewall.Result.RuleID != "firewall" || firewall.Result.Fact != posture.FactFirewall {
				t.Fatalf("firewall is not joined on its exact binding: %+v", firewall)
			}
			if name == "fresh mismatch" && (firewall.Result.Evidence[0].Observed == nil || *firewall.Result.Evidence[0].Observed || firewall.Result.Evidence[0].AgeSeconds != 3600) {
				t.Fatalf("the typed observed value and age are not kept: %+v", firewall.Result.Evidence)
			}
			if sipLine := ruleReport(t, report, sipRule); sipLine.Disposition != CheckOnly || sipLine.Result == nil || sipLine.Result.State != posture.RuleCompliant {
				t.Fatalf("sip = %+v", sipLine)
			}
			gap := ruleReport(t, report, gatekeeperRule)
			if gap.Evidence != EvidenceCoverageGap || gap.Result != nil || gap.Posture != nil || gap.Disposition != Unsupported || gap.Reason != ReasonNoEquivalentEvidence {
				t.Fatalf("gatekeeper = %+v, want a visible coverage gap with no verdict", gap)
			}
		})
	}
}

// Only the exact verdict for the same enrolment counts. Anything else is
// unavailable, never compliance, even when the other verdict is compliant.
func TestReportTreatsAbsentOrMismatchedVerdictsAsUnavailable(t *testing.T) {
	revision := fixtureRevision(t)
	compliant := func() *posture.Device {
		return evaluated(posture.Subject{Observations: []posture.Observation{
			observation(posture.FactSystemIntegrityProtection, posture.SourceSecurityInfo, time.Hour, true),
			observation(posture.FactFirewall, posture.SourceSecurityInfo, time.Hour, true),
		}})
	}
	cases := map[string]struct {
		device func() *posture.Device
		want   string
	}{
		"no verdict": {func() *posture.Device { return nil }, UnavailableNoVerdict},
		"other enrolment": {func() *posture.Device {
			d := compliant()
			d.EnrolmentID = "00000000-0000-4000-8000-000000000002"
			return d
		}, UnavailableOtherEnrolment},
		"other policy version": {func() *posture.Device {
			d := compliant()
			d.Verdict.PolicyVersion++
			return d
		}, UnavailablePolicyMismatch},
		"other policy": {func() *posture.Device { d := compliant(); d.Verdict.PolicyID = "ios"; return d }, UnavailablePolicyMismatch},
		"rule missing from the verdict": {func() *posture.Device {
			d := compliant()
			d.Verdict.Rules = nil
			return d
		}, UnavailableRuleAbsent},
		"same rule id, another predicate": {func() *posture.Device {
			d := compliant()
			for index := range d.Verdict.Rules {
				d.Verdict.Rules[index].Fact = "renamed-" + d.Verdict.Rules[index].Fact
			}
			return d
		}, UnavailablePredicateChange},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			report := revision.Report(enrolment, tc.device())
			for _, id := range []string{firewallRule, sipRule} {
				line := ruleReport(t, report, id)
				if line.Evidence != EvidenceUnavailable || line.Unavailable != tc.want || line.Result != nil {
					t.Fatalf("%s = %+v, want unavailable (%s) with no result", id, line, tc.want)
				}
			}
			if gap := ruleReport(t, report, gatekeeperRule); gap.Evidence != EvidenceCoverageGap {
				t.Fatalf("gatekeeper = %+v", gap)
			}
		})
	}
}

// The benchmark is reviewed for one macOS version. A compliant posture result
// on any other Mac is not a benchmark result, and a Mac that has reported no
// readable version is never assumed to be on the reviewed one.
func TestReportAppliesOnlyToTheReviewedMacOSVersion(t *testing.T) {
	revision := fixtureRevision(t)
	version := func(value string) *string { return &value }
	for name, tc := range map[string]struct {
		platform    string
		version     *string
		evidence    Evidence
		unavailable string
	}{
		"the reviewed release":  {"macos", version("27.0"), EvidenceVerdict, ""},
		"a later release of it": {"macos", version("27.2.1"), EvidenceVerdict, ""},
		"the version alone":     {"macos", version("27"), EvidenceVerdict, ""},
		"an earlier macOS":      {"macos", version("26.7.1"), EvidenceNotApplicable, ""},
		"a later macOS":         {"macos", version("28.0"), EvidenceNotApplicable, ""},
		"a longer number":       {"macos", version("270.0"), EvidenceNotApplicable, ""},
		"another platform":      {"ios", version("27.0"), EvidenceNotApplicable, ""},
		"no version":            {"macos", nil, EvidenceUnavailable, UnavailableOSVersion},
		"an empty version":      {"macos", version(""), EvidenceUnavailable, UnavailableOSVersion},
		"an unreadable version": {"macos", version("27 beta"), EvidenceUnavailable, UnavailableOSVersion},
	} {
		t.Run(name, func(t *testing.T) {
			device := evaluated(posture.Subject{Observations: []posture.Observation{
				observation(posture.FactSystemIntegrityProtection, posture.SourceSecurityInfo, time.Hour, true),
				observation(posture.FactFirewall, posture.SourceSecurityInfo, time.Hour, true),
			}})
			device.Platform, device.AuthenticatedOSVersion = tc.platform, tc.version
			report := revision.Report(enrolment, device)
			for _, id := range []string{firewallRule, sipRule} {
				line := ruleReport(t, report, id)
				if line.Evidence != tc.evidence || line.Unavailable != tc.unavailable || (line.Result != nil) != (tc.evidence == EvidenceVerdict) {
					t.Errorf("%s = %+v", id, line)
				}
			}
			if gap := ruleReport(t, report, gatekeeperRule); gap.Evidence != EvidenceCoverageGap {
				t.Errorf("gatekeeper = %+v", gap)
			}
		})
	}
}

// An exception the evaluator honoured is shown as excepted with its evidence
// and reference; an expired one or one on another rule leaves the mismatch.
func TestReportKeepsExceptionsAsWaiversWithEvidence(t *testing.T) {
	revision := fixtureRevision(t)
	failing := []posture.Observation{
		observation(posture.FactSystemIntegrityProtection, posture.SourceSecurityInfo, time.Hour, true),
		observation(posture.FactFirewall, posture.SourceSecurityInfo, time.Hour, false),
	}
	active := posture.Exception{ID: "e1", RuleID: "firewall", Scope: posture.ScopeDevice, GrantedAt: reportNow.Add(-time.Hour), ExpiresAt: reportNow.Add(time.Hour)}
	firewall := ruleReport(t, revision.Report(enrolment, evaluated(posture.Subject{Observations: failing, Exceptions: []posture.Exception{active}})), firewallRule)
	if firewall.Result == nil || firewall.Result.State != posture.RuleExcepted || firewall.Result.Exception == nil || firewall.Result.Exception.ID != "e1" ||
		len(firewall.Result.Evidence) != 1 || firewall.Result.Evidence[0].Observed == nil || *firewall.Result.Evidence[0].Observed {
		t.Fatalf("firewall = %+v, want excepted with the failing evidence kept", firewall.Result)
	}
	for name, exception := range map[string]posture.Exception{
		"expired":      {ID: "e2", RuleID: "firewall", Scope: posture.ScopeDevice, GrantedAt: reportNow.Add(-2 * time.Hour), ExpiresAt: reportNow},
		"another rule": {ID: "e3", RuleID: "storage-encryption", Scope: posture.ScopeDevice, GrantedAt: reportNow.Add(-time.Hour), ExpiresAt: reportNow.Add(time.Hour)},
	} {
		t.Run(name, func(t *testing.T) {
			line := ruleReport(t, revision.Report(enrolment, evaluated(posture.Subject{Observations: failing, Exceptions: []posture.Exception{exception}})), firewallRule)
			if line.Result == nil || line.Result.State != posture.RuleNonCompliant || line.Result.Reason != posture.ReasonValueMismatch || line.Result.Exception != nil {
				t.Fatalf("firewall = %+v, want the mismatch visible", line.Result)
			}
		})
	}
}
