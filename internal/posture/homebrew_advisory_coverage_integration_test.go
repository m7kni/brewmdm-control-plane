package posture

import (
	"testing"
	"time"
)

func TestPostureCriticalVulnerabilityRuleRequiresAdvisoryCoverage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, assessment, severity string
		addUnmapped                bool
		wantState                  RuleState
		wantReason                 Reason
	}{
		{"partly unmapped", "zero-findings", "", true, RuleUnknown, ReasonFactInvalid},
		{"all unmapped", "unmapped", "", false, RuleUnknown, ReasonFactMissing},
		{"fully assessed clean", "zero-findings", "", false, RuleCompliant, ReasonSatisfied},
		{"partly unmapped with overdue critical finding", "findings", "CRITICAL", true, RuleNonCompliant, ReasonValueMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := startPosture(t)
			mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
			agent := p.endpoint(mac, "verified")
			p.setting("compliance.criticalVulnerabilityGraceDays", "1")
			refresh := p.refresh(agent, tc.assessment, tc.severity)
			if tc.addUnmapped {
				// The second package is from the same agent, observation and refresh.
				p.exec(`INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state)
 SELECT refresh_id,device_id,observation_id,kind,tap_key,'fixture-unmapped','1.0.0','unmapped'
 FROM advisory_package_assessments WHERE refresh_id=$1 AND device_id=$2`, refresh, agent)
			}
			if tc.severity != "" {
				p.transition(refresh, agent, "detected", 48*time.Hour)
			}
			p.wantRule(mac, "critical-vulnerabilities", tc.wantState, tc.wantReason)
		})
	}
}
