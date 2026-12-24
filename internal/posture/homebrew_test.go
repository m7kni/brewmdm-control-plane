package posture

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/policyassignmentstate"
)

var homebrewBounds = HomebrewBounds{Liveness: 7 * 24 * time.Hour, CriticalGrace: 15 * 24 * time.Hour, AdvisoryMaxAge: 72 * time.Hour}

func homebrewVerdict(agent *AgentFacts) Verdict {
	subject := Subject{LastSeenAt: seen(time.Minute)}
	observeHomebrew(MacOSPolicy, agent, testNow, homebrewBounds, &subject)
	return Evaluate(MacOSPolicy, subject, testNow, testLimits)
}

// A stalled advisory refresh has its own bound: a longer evidence age never
// makes its old answer current again.
func TestStalledAdvisoryRefreshIsStaleHoweverLongEvidenceCounts(t *testing.T) {
	subject := Subject{LastSeenAt: seen(time.Minute)}
	observeHomebrew(MacOSPolicy, &AgentFacts{LastSeenAt: testNow, Advisory: &AdvisoryFacts{AssessedAt: testNow.Add(-73 * time.Hour)}}, testNow, homebrewBounds, &subject)
	verdict := Evaluate(MacOSPolicy, subject, testNow, Limits{FactMaxAge: 30 * 24 * time.Hour, OfflineNonCompliant: 120 * 24 * time.Hour})
	if got := ruleResult(t, verdict, "critical-vulnerabilities"); got.State != RuleStale || got.Reason != ReasonFactStale {
		t.Fatalf("stalled refresh = %s/%s, want stale", got.State, got.Reason)
	}
}

// The minimum release is compared as numbers, at its own bound.
func TestHomebrewCurrentComparesReleases(t *testing.T) {
	bounds := homebrewBounds
	bounds.MinimumHomebrew = "4.10.0"
	reported := func(version string, ago time.Duration) *AgentFacts {
		return &AgentFacts{LastSeenAt: testNow, Homebrew: &HomebrewVersionFacts{Version: version, ReportedAt: testNow.Add(-ago)}}
	}
	for name, tc := range map[string]struct {
		agent    *AgentFacts
		state    RuleState
		reason   Reason
		evidence int
	}{
		"no agent":               {nil, RuleUnknown, ReasonFactMissing, 0},
		"no inventory":           {&AgentFacts{LastSeenAt: testNow}, RuleUnknown, ReasonFactMissing, 0},
		"the minimum":            {reported("4.10.0", time.Hour), RuleCompliant, ReasonSatisfied, 1},
		"older as a number":      {reported("4.9.9", time.Hour), RuleNonCompliant, ReasonValueMismatch, 1},
		"newer":                  {reported("5.0.0", time.Hour), RuleCompliant, ReasonSatisfied, 1},
		"a build after it":       {reported("4.10.0-3-gabc1234", time.Hour), RuleCompliant, ReasonSatisfied, 1},
		"a build after an older": {reported("4.9.0-99-gabc1234", time.Hour), RuleNonCompliant, ReasonValueMismatch, 1},
		"no exact release":       {reported(">=4.3.0 (shallow or no git repository)", time.Hour), RuleUnknown, ReasonFactInvalid, 1},
		"at the liveness bound":  {reported("5.0.0", 7*24*time.Hour), RuleCompliant, ReasonSatisfied, 1},
		"past it":                {reported("5.0.0", 7*24*time.Hour+time.Second), RuleStale, ReasonFactStale, 1},
	} {
		t.Run(name, func(t *testing.T) {
			policy := MacOSPolicy
			subject := Subject{LastSeenAt: seen(time.Minute)}
			observeHomebrew(policy, tc.agent, testNow, bounds, &subject)
			got := ruleResult(t, Evaluate(policy, subject, testNow, testLimits), "homebrew-current")
			if got.State != tc.state || got.Reason != tc.reason || len(got.Evidence) != tc.evidence {
				t.Fatalf("homebrew-current = %s/%s with evidence %+v, want %s/%s and %d", got.State, got.Reason, got.Evidence, tc.state, tc.reason, tc.evidence)
			}
		})
	}
}

func TestHomebrewRulesJudgeOnlyProvenAgentFacts(t *testing.T) {
	revision := int64(7)
	old := testNow.Add(-90 * 24 * time.Hour)
	policy := func(outcome string, reported *time.Time) *AgentFacts {
		return &AgentFacts{LastSeenAt: testNow, Policy: policyassignmentstate.Conformance{BaselineRevision: &revision, Outcome: outcome, ReportedAt: reported}}
	}
	advisory := func(facts AdvisoryFacts) *AgentFacts { return &AgentFacts{LastSeenAt: testNow, Advisory: &facts} }
	fresh := testNow.Add(-30 * time.Hour)
	for name, tc := range map[string]struct {
		rule     string
		agent    *AgentFacts
		state    RuleState
		reason   Reason
		evidence int
	}{
		"no agent":                        {"agent-reporting", nil, RuleUnknown, ReasonFactMissing, 0},
		"silent within the bound":         {"agent-reporting", &AgentFacts{LastSeenAt: testNow.Add(-7 * 24 * time.Hour)}, RuleCompliant, ReasonSatisfied, 1},
		"silent past the bound":           {"agent-reporting", &AgentFacts{LastSeenAt: testNow.Add(-7*24*time.Hour - time.Second)}, RuleNonCompliant, ReasonValueMismatch, 1},
		"no agent policy":                 {"homebrew-policy-conformance", nil, RuleUnknown, ReasonFactMissing, 0},
		"no effective policy":             {"homebrew-policy-conformance", &AgentFacts{LastSeenAt: testNow}, RuleUnknown, ReasonReferenceMissing, 0},
		"unacknowledged delivery":         {"homebrew-policy-conformance", policy("unknown", nil), RuleUnknown, ReasonFactMissing, 0},
		"applied long ago still holds":    {"homebrew-policy-conformance", policy("applied", &old), RuleCompliant, ReasonSatisfied, 1},
		"refused":                         {"homebrew-policy-conformance", policy("refused", &old), RuleNonCompliant, ReasonValueMismatch, 1},
		"failed":                          {"homebrew-policy-conformance", policy("failed", &old), RuleNonCompliant, ReasonValueMismatch, 1},
		"unrecognised outcome":            {"homebrew-policy-conformance", policy("later", &old), RuleUnknown, ReasonFactInvalid, 1},
		"never assessed":                  {"critical-vulnerabilities", &AgentFacts{LastSeenAt: testNow}, RuleUnknown, ReasonFactMissing, 0},
		"assessed with nothing overdue":   {"critical-vulnerabilities", advisory(AdvisoryFacts{AssessedAt: fresh}), RuleCompliant, ReasonSatisfied, 1},
		"incomplete is never a pass":      {"critical-vulnerabilities", advisory(AdvisoryFacts{AssessedAt: fresh, Incomplete: true}), RuleUnknown, ReasonFactInvalid, 1},
		"overdue decides when incomplete": {"critical-vulnerabilities", advisory(AdvisoryFacts{AssessedAt: fresh, Incomplete: true, OverdueCritical: 1}), RuleNonCompliant, ReasonValueMismatch, 1},
		"a stalled refresh is stale":      {"critical-vulnerabilities", advisory(AdvisoryFacts{AssessedAt: testNow.Add(-73 * time.Hour)}), RuleStale, ReasonFactStale, 1},
		"no supported-release reference":  {"homebrew-current", &AgentFacts{LastSeenAt: testNow}, RuleUnknown, ReasonReferenceMissing, 0},
		"no reference and no agent":       {"homebrew-current", nil, RuleUnknown, ReasonReferenceMissing, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := ruleResult(t, homebrewVerdict(tc.agent), tc.rule)
			if got.State != tc.state || got.Reason != tc.reason || len(got.Evidence) != tc.evidence {
				t.Fatalf("%s = %s/%s with evidence %+v, want %s/%s and %d", tc.rule, got.State, got.Reason, got.Evidence, tc.state, tc.reason, tc.evidence)
			}
		})
	}
}
