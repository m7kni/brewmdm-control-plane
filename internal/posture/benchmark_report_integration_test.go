package posture_test

import (
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// reviewedRevision is the reviewed identity of the benchmark fixture's first
// revision (internal/mdm/benchmark/testdata/anchors-1.golden.json). Import
// refuses anything that does not hash to it, so this review cannot drift from
// the one the benchmark package pins.
const reviewedRevision = "sha256:634d3dd2dc15819396bf918f22a295406675219c309acb8aac592a4e561cd1bb"

func fixtureRevision(t *testing.T) benchmark.Revision {
	t.Helper()
	raw, err := os.ReadFile("../mdm/benchmark/testdata/anchors.candidate.json")
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := benchmark.DecodeCandidate(raw)
	if err != nil {
		t.Fatal(err)
	}
	enabled := true
	revision, err := benchmark.Import(candidate, benchmark.Review{
		Scope:         benchmark.Scope{Kind: benchmark.ScopeSubset, Name: "fixture-anchors"},
		AppleRevision: "4247d8083a5d86f9e10df303ba5f60d7e5f48f3c",
		Revision:      reviewedRevision,
		Rules: []benchmark.ReviewedRule{
			{
				ID: "system_settings_firewall_enable", Path: "src/mscp/data/rules/system_settings/system_settings_firewall_enable.yaml",
				Blob: "91f166240f38239759f941c25871a38d97d42e0e", Check: true, Disposition: benchmark.Enforceable,
				Configuration: &benchmark.Configuration{
					Family: "profile", Schema: "com.apple.security.firewall", PayloadType: "com.apple.security.firewall",
					Keys:   []benchmark.Setting{{Path: "EnableFirewall", Boolean: &enabled}},
					Target: benchmark.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"},
				},
				Posture: &benchmark.PostureBinding{PolicyID: "macos", PolicyVersion: 3, RuleID: "firewall", Fact: "firewall-enabled"},
			},
			{
				ID: "os_sip_enable", Path: "src/mscp/data/rules/os/os_sip_enable.yaml",
				Blob: "a784b7403ef1b57c8e5020553a06025c5c900576", Check: true, Disposition: benchmark.CheckOnly,
				Posture: &benchmark.PostureBinding{PolicyID: "macos", PolicyVersion: 3, RuleID: "system-integrity-protection", Fact: "system-integrity-protection-enabled"},
			},
			{
				ID: "system_settings_gatekeeper_identified_developers_allowed", Path: "src/mscp/data/rules/system_settings/system_settings_gatekeeper_identified_developers_allowed.yaml",
				Blob: "964092044f3ca5d2c851d9052c60958cd7b79c76", Check: true, Disposition: benchmark.Unsupported,
				Missing: "gatekeeper-allowed-app-source-tier",
			},
		},
	})
	if err != nil {
		t.Fatalf("Import = %v", err)
	}
	return revision
}

func firewallOff() map[string]string {
	facts := posture.GoodMacFacts("true")
	facts["SecurityInfo/SecurityInfo/FirewallSettings"] = "{\"schemaVersion\":1,\"state\":\"reported\",\"settings\":{\"FirewallEnabled\":false}}"
	return facts
}

func benchmarkLine(t *testing.T, report benchmark.Report, id string) benchmark.RuleReport {
	t.Helper()
	for _, line := range report.Rules {
		if line.ID == id {
			return line
		}
	}
	t.Fatalf("no report line for %s", id)
	return benchmark.RuleReport{}
}

// The benchmark report reuses the posture service's own exception handling:
// cohort eligibility is decided by the service read, not by the benchmark or
// the pure evaluator. A sole matching active cohort exception is shown as
// excepted with its evidence; an expired one, one for another rule or
// policy, or one whose cohort revision is no longer current leaves the
// firewall mismatch visible as the deviation.
func TestBenchmarkReportUsesThePostureServiceExceptionsAndCohortEligibility(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	ctx := t.Context()
	revision := fixtureRevision(t)
	owner := p.Owner()
	expires := time.Now().UTC().Truncate(time.Second).Add(30 * 24 * time.Hour)

	excepted := p.Mac(time.Hour, time.Hour, firewallOff())
	waived := p.Group("Waived", []uuid.UUID{excepted})
	if _, err := p.Service().GrantCohort(ctx, owner, posture.CohortGrantRequest{GroupID: waived.String(), GroupRevision: 1, PolicyID: "macos", RuleID: "firewall", ExpiresAt: expires}); err != nil {
		t.Fatalf("cohort grant = %v", err)
	}

	moved := p.Mac(time.Hour, time.Hour, firewallOff())
	changed := p.Group("Changed", []uuid.UUID{moved})
	if _, err := p.Service().GrantCohort(ctx, owner, posture.CohortGrantRequest{GroupID: changed.String(), GroupRevision: 1, PolicyID: "macos", RuleID: "firewall", ExpiresAt: expires}); err != nil {
		t.Fatalf("cohort grant = %v", err)
	}
	p.Revise(changed, moved) // the pinned revision is no longer current

	otherRule := p.Mac(time.Hour, time.Hour, firewallOff())
	encryption := p.Group("Encryption", []uuid.UUID{otherRule})
	if _, err := p.Service().GrantCohort(ctx, owner, posture.CohortGrantRequest{GroupID: encryption.String(), GroupRevision: 1, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: expires}); err != nil {
		t.Fatalf("cohort grant = %v", err)
	}

	otherPolicy := p.Mac(time.Hour, time.Hour, firewallOff())
	phones := p.Group("Phones", []uuid.UUID{otherPolicy})
	p.Exec("INSERT INTO posture_cohort_exceptions(id,group_id,group_revision,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,1,'ios','firewall',$3,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 day')", uuid.New(), phones, owner.UserID)

	expired := p.Mac(time.Hour, time.Hour, firewallOff())
	lapsed := p.Group("Lapsed", []uuid.UUID{expired})
	p.Exec("INSERT INTO posture_cohort_exceptions(id,group_id,group_revision,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,1,'macos','firewall',$3,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')", uuid.New(), lapsed, owner.UserID)

	report := func(enrolment uuid.UUID) benchmark.Report {
		t.Helper()
		view, err := p.Service().Device(ctx, owner, enrolment.String())
		if err != nil {
			t.Fatalf("Device = %v", err)
		}
		return revision.Report(enrolment.String(), &view.Device)
	}

	waivedReport := report(excepted)
	firewall := benchmarkLine(t, waivedReport, "system_settings_firewall_enable")
	if firewall.Evidence != benchmark.EvidenceVerdict || firewall.Result == nil || firewall.Result.State != posture.RuleExcepted ||
		firewall.Result.Exception == nil || firewall.Result.Exception.Scope != posture.ScopeCohort || firewall.Result.Exception.GroupID == nil || *firewall.Result.Exception.GroupID != waived.String() ||
		len(firewall.Result.Evidence) != 1 || firewall.Result.Evidence[0].Observed == nil || *firewall.Result.Evidence[0].Observed {
		t.Fatalf("firewall = %+v, want the cohort waiver with the failing evidence kept", firewall.Result)
	}
	if sip := benchmarkLine(t, waivedReport, "os_sip_enable"); sip.Result == nil || sip.Result.State != posture.RuleCompliant {
		t.Fatalf("sip = %+v", sip.Result)
	}
	if gap := benchmarkLine(t, waivedReport, "system_settings_gatekeeper_identified_developers_allowed"); gap.Evidence != benchmark.EvidenceCoverageGap || gap.Result != nil {
		t.Fatalf("gatekeeper = %+v, want a coverage gap with no exception", gap)
	}

	for name, enrolment := range map[string]uuid.UUID{"ineligible cohort": moved, "another rule": otherRule, "another policy": otherPolicy, "expired": expired} {
		t.Run(name, func(t *testing.T) {
			line := benchmarkLine(t, report(enrolment), "system_settings_firewall_enable")
			if line.Evidence != benchmark.EvidenceVerdict || line.Result == nil || line.Result.State != posture.RuleNonCompliant || line.Result.Reason != posture.ReasonValueMismatch || line.Result.Exception != nil {
				t.Fatalf("firewall = %+v, want the value mismatch visible with no exception", line.Result)
			}
		})
	}
}
