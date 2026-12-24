package posture

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The fixtures below write the rows the agent check-in, policy delivery and
// advisory refresh write, so these tests run the verdict's own reads.

func (p postureHarness) agentSeen(agent uuid.UUID, ago time.Duration) {
	p.t.Helper()
	p.exec(`UPDATE managed_endpoints SET last_seen_at=seen.at,
 first_authoritative_activity_at=COALESCE(first_authoritative_activity_at,seen.at)
 FROM (SELECT clock_timestamp()-make_interval(secs => $2) AS at) seen WHERE id=$1`, agent, ago.Seconds())
}

// fleetBaseline makes revision the fleet-wide Homebrew policy.
func (p postureHarness) fleetBaseline(revision int64) {
	p.t.Helper()
	p.exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
 SELECT 1,instance_id,decode(repeat('01',65),'hex'),decode(repeat('02',32),'hex'),1,decode(repeat('03',12),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',16),'hex'),'active',clock_timestamp() FROM brewmdm_instance_identity ON CONFLICT DO NOTHING`)
	p.exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES(gen_random_uuid(),$1,$2,clock_timestamp(),1,'x',decode(repeat('06',32),'hex'))`, revision, uuid.MustParse(p.owner.UserID))
	p.exec(`UPDATE policy_state SET current_baseline_revision=$1, active_signing_epoch=1 WHERE singleton`, revision)
}

func (p postureHarness) deliver(agent uuid.UUID, effective, baseline int64) {
	p.t.Helper()
	p.exec(`INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES($1,$2,$3,clock_timestamp())`, agent, effective, baseline)
}

func (p postureHarness) acknowledgePolicy(agent uuid.UUID, effective int64, outcome string) {
	p.t.Helper()
	var reason *string
	if outcome != "applied" {
		reason = ptr("fixture")
	}
	p.exec(`INSERT INTO policy_application_acknowledgements(acknowledgement_id,endpoint_id,effective_revision,outcome,reason,occurred_at_wire,occurred_at,received_at) VALUES(gen_random_uuid(),$1,$2,$3,$4,'2026-08-28T00:00:00Z',clock_timestamp(),clock_timestamp())`, agent, effective, outcome, reason)
}

// refresh records one advisory refresh, newer than any before it, that
// assessed one package on the agent. A non-empty severity is one open finding.
func (p postureHarness) refresh(agent uuid.UUID, state, severity string) uuid.UUID {
	p.t.Helper()
	refresh, observation := uuid.New(), uuid.New()
	p.exec(`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) SELECT $1,'multi','available',at,at,at FROM (SELECT clock_timestamp() AS at) instant`, refresh)
	p.exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES($1,$2,'gzip',1,clock_timestamp())`, agent, observation[:])
	p.exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT $1,$2,at,at,at,at,'1','5.0.0','hash',$3,true,'baseline' FROM (SELECT clock_timestamp() AS at) instant`, agent, observation, observation[:])
	mapping := map[bool]*string{true: ptr("fixture")}[state != "unmapped"]
	confidence := map[bool]*string{true: ptr("curated")}[state != "unmapped"]
	p.exec(`INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version)
 VALUES($1,$2,$3,'formula','homebrew/core','curl','8.0.0',$4,$5,$5,$6,$5,$5)`, refresh, agent, observation, state, mapping, confidence)
	if severity != "" {
		p.exec(`INSERT INTO advisory_findings(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,source,mapping_confidence)
 VALUES($1,$2,$3,'formula','homebrew/core','curl','8.0.0','ADV-1',$4,'[]'::jsonb,'osv.dev','curated')`, refresh, agent, observation, severity)
	}
	return refresh
}

func TestCriticalPostureExcludesOnlyACurrentlyAcceptedFinding(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	agent := p.endpoint(mac, "verified")
	refresh := p.refresh(agent, "findings", "CRITICAL")
	p.exec(`UPDATE advisory_findings SET advisory_id='CVE-2099-12345' WHERE refresh_id=$1`, refresh)
	p.exec(`INSERT INTO advisory_risk_acceptances(id,advisory_id,reason,accepted_at,expires_at)
 VALUES (gen_random_uuid(),'CVE-2099-12345','Fixture reason',statement_timestamp()-interval '2 hours',statement_timestamp()-interval '1 hour')`)
	p.wantRule(mac, "critical-vulnerabilities", RuleNonCompliant, ReasonValueMismatch)
	p.exec(`INSERT INTO advisory_risk_acceptances(id,advisory_id,reason,accepted_at,expires_at)
 VALUES (gen_random_uuid(),'CVE-2099-12345','Fixture reason',statement_timestamp(),statement_timestamp()+interval '1 hour')`)
	p.wantRule(mac, "critical-vulnerabilities", RuleCompliant, ReasonSatisfied)
}

func (p postureHarness) transition(refresh, agent uuid.UUID, kind string, ago time.Duration) {
	p.t.Helper()
	var reason *string
	if kind == "resolved" {
		reason = ptr("no_longer_reported")
	}
	p.exec(`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,resolution_reason,installed_versions,occurred_at,first_detection_known)
 VALUES($1,$2,'formula','homebrew/core','curl','ADV-1',$3,$4,'["8.0.0"]'::jsonb,clock_timestamp()-make_interval(secs => $5),$3 = 'detected')`, refresh, agent, kind, reason, ago.Seconds())
}

// inventory makes one Homebrew inventory, accepted ago, the agent's current one.
func (p postureHarness) inventory(agent uuid.UUID, version string, ago time.Duration) {
	p.t.Helper()
	observation := uuid.New()
	p.exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES($1,$2,'gzip',1,clock_timestamp())`, agent, observation[:])
	p.exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT $1,$2,at,at,at,at,'1',$4,'hash',$3,true,'baseline' FROM (SELECT clock_timestamp()-make_interval(secs => $5) AS at) instant`, agent, observation, observation[:], version, ago.Seconds())
	p.exec(`INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
 VALUES($1,$2,$2,clock_timestamp(),'hash','[]'::jsonb,clock_timestamp()) ON CONFLICT (device_id) DO UPDATE SET observation_id=EXCLUDED.observation_id, history_observation_id=EXCLUDED.history_observation_id`, agent, observation)
}

func (p postureHarness) setting(key, value string) {
	p.t.Helper()
	p.exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,clock_timestamp()) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, key, value, uuid.MustParse(p.owner.UserID), uuid.MustParse(p.owner.ID))
}

// ruleState reads one rule through both public reads, which must agree.
func (p postureHarness) ruleState(enrolment uuid.UUID, rule string) RuleResult {
	p.t.Helper()
	fleet, err := p.service.Fleet(context.Background(), p.reader)
	if err != nil {
		p.t.Fatal(err)
	}
	view, err := p.service.Device(context.Background(), p.reader, enrolment.String())
	if err != nil {
		p.t.Fatal(err)
	}
	fromFleet, fromDevice := ruleOf(p.t, fleetDevice(p.t, fleet, enrolment), rule), ruleOf(p.t, view.Device, rule)
	if fromFleet.State != fromDevice.State || fromFleet.Reason != fromDevice.Reason || len(fromFleet.Evidence) != len(fromDevice.Evidence) {
		p.t.Fatalf("%s: fleet %+v, device %+v", rule, fromFleet, fromDevice)
	}
	return fromDevice
}

func (p postureHarness) wantRule(enrolment uuid.UUID, rule string, state RuleState, reason Reason) {
	p.t.Helper()
	if got := p.ruleState(enrolment, rule); got.State != state || got.Reason != reason {
		p.t.Fatalf("%s = %s/%s (%+v), want %s/%s", rule, got.State, got.Reason, got.Evidence, state, reason)
	}
}

func TestPostureHomebrewRulesReadTheCorrelatedAgent(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	for _, rule := range homebrewRules {
		p.wantRule(mac, rule, RuleUnknown, ReasonFactMissing)
	}
	// homebrew-current ships off; switched on, it has no reference to judge by.
	p.wantRule(mac, "homebrew-current", RuleSwitchedOff, ReasonSwitchedOff)
	if _, err := p.service.SetRuleSwitch(context.Background(), p.owner, "macos", "homebrew-current", false); err != nil {
		t.Fatal(err)
	}
	p.wantRule(mac, "homebrew-current", RuleUnknown, ReasonReferenceMissing)
	agent := p.endpoint(mac, "verified")

	// Liveness follows the Owner's setting, and its evidence is the check-in.
	p.agentSeen(agent, 3*24*time.Hour)
	p.wantRule(mac, "agent-reporting", RuleCompliant, ReasonSatisfied)
	if got := p.ruleState(mac, "agent-reporting"); len(got.Evidence) != 1 || got.Evidence[0].Source != SourceAgentCheckIn || got.Evidence[0].AgeSeconds < 3*24*3600 {
		t.Fatalf("check-in evidence = %+v", got.Evidence)
	}
	p.setting("notifications.endpointStoppedReportingSeconds", "86400")
	p.wantRule(mac, "agent-reporting", RuleNonCompliant, ReasonValueMismatch)
	p.agentSeen(agent, time.Minute)
	p.wantRule(mac, "agent-reporting", RuleCompliant, ReasonSatisfied)

	// Conformance follows the newest delivery of the selected baseline.
	p.wantRule(mac, "homebrew-policy-conformance", RuleUnknown, ReasonReferenceMissing)
	p.fleetBaseline(1)
	p.wantRule(mac, "homebrew-policy-conformance", RuleUnknown, ReasonFactMissing)
	p.deliver(agent, 1, 1)
	p.wantRule(mac, "homebrew-policy-conformance", RuleUnknown, ReasonFactMissing)
	p.acknowledgePolicy(agent, 1, "applied")
	p.wantRule(mac, "homebrew-policy-conformance", RuleCompliant, ReasonSatisfied)
	p.fleetBaseline(2)
	p.wantRule(mac, "homebrew-policy-conformance", RuleUnknown, ReasonFactMissing)
	p.deliver(agent, 2, 2)
	p.acknowledgePolicy(agent, 2, "failed")
	p.wantRule(mac, "homebrew-policy-conformance", RuleNonCompliant, ReasonValueMismatch)

	p.wantRule(mac, "homebrew-current", RuleUnknown, ReasonReferenceMissing)

	// An agent correlated to a second channel proves nothing about either.
	other := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	p.correlate(other, agent, "high")
	for _, enrolment := range []uuid.UUID{mac, other} {
		p.wantRule(enrolment, "agent-reporting", RuleUnknown, ReasonFactMissing)
	}
}

// homebrew-current judges the version in the agent's current inventory against
// the release the Owner named, and only that: no release named, no inventory, a
// version that names no release and an old inventory are each unknown or stale,
// never a pass. The verdict turns non-compliant on it like any other rule.
func TestPostureHomebrewCurrentAppliesTheOwnersMinimumRelease(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	agent := p.endpoint(mac, "verified")
	const rule = "homebrew-current"
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", rule, false); err != nil {
		t.Fatal(err)
	}
	p.inventory(agent, "6.0.14", time.Hour)
	p.wantRule(mac, rule, RuleUnknown, ReasonReferenceMissing)
	p.setting("compliance.minimumHomebrewVersion", `"6.0.14"`)
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)
	if got := p.ruleState(mac, rule); len(got.Evidence) != 1 || got.Evidence[0].Source != SourceHomebrewInventory || got.Evidence[0].AgeSeconds < 3600 {
		t.Fatalf("inventory evidence = %+v", got.Evidence)
	}
	// 6.0.9 is older than 6.0.14, though not as text.
	p.inventory(agent, "6.0.9", time.Hour)
	p.wantRule(mac, rule, RuleNonCompliant, ReasonValueMismatch)
	// A development build is at or after the release it names.
	p.inventory(agent, "6.0.14-38-g1f3abf4", time.Hour)
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)
	p.inventory(agent, ">=4.3.0 (shallow or no git repository)", time.Hour)
	p.wantRule(mac, rule, RuleUnknown, ReasonFactInvalid)
	p.inventory(agent, "6.1.0", 8*24*time.Hour)
	p.wantRule(mac, rule, RuleStale, ReasonFactStale)
	p.setting("notifications.endpointStoppedReportingSeconds", "864000")
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)
	other := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	p.wantRule(other, rule, RuleUnknown, ReasonFactMissing)
}

func TestPostureCriticalVulnerabilityRuleAppliesTheOwnersGracePeriod(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	agent := p.endpoint(mac, "verified")
	const rule = "critical-vulnerabilities"
	const day = 24 * time.Hour

	p.wantRule(mac, rule, RuleUnknown, ReasonFactMissing)
	// No package on the Mac could be looked up, so nothing was checked.
	p.refresh(agent, "unmapped", "")
	p.wantRule(mac, rule, RuleUnknown, ReasonFactMissing)
	p.refresh(agent, "zero-findings", "")
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)

	// A finding that is not critical never counts, however old.
	high := p.refresh(agent, "findings", "HIGH")
	p.transition(high, agent, "detected", 40*day)
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)

	// The default grace period is 15 days; the Owner's value replaces it.
	p.refresh(agent, "findings", "Critical")
	p.wantRule(mac, rule, RuleNonCompliant, ReasonValueMismatch)
	p.setting("compliance.criticalVulnerabilityGraceDays", "60")
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)
	p.setting("compliance.criticalVulnerabilityGraceDays", "39")
	p.wantRule(mac, rule, RuleNonCompliant, ReasonValueMismatch)

	// A finding that closed and opened again ages from the new detection.
	closed := p.refresh(agent, "zero-findings", "")
	p.transition(closed, agent, "resolved", 5*day)
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)
	reopened := p.refresh(agent, "findings", "CRITICAL")
	p.transition(reopened, agent, "detected", 2*day)
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)
	p.setting("compliance.criticalVulnerabilityGraceDays", "1")
	p.wantRule(mac, rule, RuleNonCompliant, ReasonValueMismatch)

	// An assessment that could not finish is never a pass.
	p.refresh(agent, "provider-unavailable", "")
	p.wantRule(mac, rule, RuleUnknown, ReasonFactInvalid)
	p.refresh(agent, "disabled", "")
	p.wantRule(mac, rule, RuleUnknown, ReasonFactInvalid)

	// Nor is an assessment whose refresh stopped running.
	p.refresh(agent, "zero-findings", "")
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)
	p.exec(`UPDATE advisory_refreshes SET completed_at=completed_at-interval '73 hours', provider_as_of=provider_as_of-interval '73 hours', inventory_as_of=inventory_as_of-interval '73 hours'`)
	p.wantRule(mac, rule, RuleStale, ReasonFactStale)
}

func TestPostureCriticalFindingOfUnknownAgeCannotPassTheGraceCheck(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	agent := p.endpoint(mac, "verified")
	const rule = "critical-vulnerabilities"
	refresh := p.refresh(agent, "findings", "CRITICAL")
	p.transition(refresh, agent, "detected", 2*24*time.Hour)
	p.wantRule(mac, rule, RuleCompliant, ReasonSatisfied)

	p.exec(`UPDATE advisory_finding_transitions SET first_detection_known=false WHERE refresh_id=$1`, refresh)
	p.wantRule(mac, rule, RuleUnknown, ReasonFactInvalid)
	p.setting("compliance.criticalVulnerabilityGraceDays", "1")
	p.wantRule(mac, rule, RuleNonCompliant, ReasonValueMismatch)
}

// A device that turns non-compliant because of a Homebrew rule alone raises
// the existing posture notification exactly once, concurrent sweeps included,
// and again only after a recovery. Each rule is an Owner switch like any other.
func TestPostureHomebrewRuleNotifiesOncePerTransition(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("true")})
	p.currentMacOS(mac)
	agent := p.endpoint(mac, "verified")
	// The first check-in must predate the last check-in used for the silent-agent transition.
	p.agentSeen(agent, 8*24*time.Hour+time.Minute)
	p.agentSeen(agent, time.Minute)
	p.fleetBaseline(1)
	p.deliver(agent, 1, 1)
	p.acknowledgePolicy(agent, 1, "applied")
	p.refresh(agent, "zero-findings", "")
	// Keep the exact shipped policy, including the default-off Homebrew
	// version check. The Overview and sweep must agree.
	wantFleet := func(want Counts) {
		t.Helper()
		view, err := p.service.Fleet(ctx, p.reader)
		if err != nil {
			t.Fatal(err)
		}
		if *view.Counts != want {
			t.Fatalf("fleet counts = %+v, want %+v", view.Counts, want)
		}
		if rule := ruleOf(t, fleetDevice(t, view, mac), "homebrew-current"); rule.State != RuleSwitchedOff {
			t.Errorf("homebrew-current = %+v, want switched off", rule)
		}
	}
	wantFleet(Counts{Compliant: 1})
	alarms := func() int {
		return p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.device.non-compliant' AND subject_id=$1`, mac)
	}
	sweep := func(want int) {
		t.Helper()
		if n, err := p.service.Sweep(ctx); err != nil || n != want {
			t.Fatalf("sweep = %d, %v; want %d", n, err, want)
		}
	}
	sweep(0)
	if n := p.count(`SELECT count(*) FROM posture_verdict_states WHERE enrolment_id=$1 AND state='compliant'`, mac); n != 1 {
		t.Fatal("the healthy Mac's baseline is not compliant")
	}
	p.agentSeen(agent, 8*24*time.Hour)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = p.service.Sweep(ctx)
		}()
	}
	wg.Wait()
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	sweep(0)
	if alarms() != 1 {
		t.Fatalf("a silent agent raised %d alarms, want 1", alarms())
	}
	wantFleet(Counts{NonCompliant: 1})
	// A second Homebrew rule failing on an already failing Mac is no transition.
	found := p.refresh(agent, "findings", "CRITICAL")
	p.transition(found, agent, "detected", 20*24*time.Hour)
	sweep(0)
	p.agentSeen(agent, time.Minute)
	sweep(0)
	if alarms() != 1 {
		t.Fatalf("a still failing Mac raised %d alarms, want 1", alarms())
	}
	// Switching the failing rule off is the recovery; back on fails anew.
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "critical-vulnerabilities", true); err != nil {
		t.Fatal(err)
	}
	p.wantRule(mac, "critical-vulnerabilities", RuleSwitchedOff, ReasonSwitchedOff)
	sweep(1)
	wantFleet(Counts{Compliant: 1})
	for _, event := range []string{"posture.device.non-compliant", "posture.device.recovered"} {
		if n := p.count(`SELECT count(*) FROM outbox_events o JOIN audit_events a ON a.id::text=o.payload->>'auditEventId' WHERE a.event_type=$1 AND a.subject_id=$2 AND o.topic='audit.event-recorded'`, event, mac); n != 1 {
			t.Fatalf("%s wake-ups = %d, want 1", event, n)
		}
	}
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "critical-vulnerabilities", false); err != nil {
		t.Fatal(err)
	}
	sweep(1)
	sweep(0)
	if alarms() != 2 {
		t.Fatalf("a recovery and a new failure raised %d alarms, want 2", alarms())
	}
}

// homebrew-current ships off: no row says so, the Owner can switch it on and
// back, each move is audited once, and a move to the position it already holds
// is a conflict, the shipped one included.
func TestPostureHomebrewCurrentShipsOffAndIsAnOwnerSwitch(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	move := func(off bool, want error) {
		t.Helper()
		result, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "homebrew-current", off)
		if !errors.Is(err, want) || (want == nil && result.SwitchedOff != off) {
			t.Fatalf("switch off=%v = %+v, %v; want %v", off, result, err, want)
		}
	}
	audited := func(off, on int) {
		t.Helper()
		gotOff, gotOn := p.count(`SELECT count(*) FROM audit_events WHERE event_type = 'posture.rule.switched-off'`), p.count(`SELECT count(*) FROM audit_events WHERE event_type = 'posture.rule.switched-on'`)
		if gotOff != off || gotOn != on {
			t.Fatalf("audited off=%d on=%d, want %d and %d", gotOff, gotOn, off, on)
		}
	}
	p.wantRule(mac, "homebrew-current", RuleSwitchedOff, ReasonSwitchedOff)
	move(true, ErrConflict)
	audited(0, 0)
	if n := p.count(`SELECT count(*) FROM posture_rule_switches`); n != 0 {
		t.Fatalf("a refused switch wrote %d rows", n)
	}
	for round := 1; round <= 2; round++ {
		move(false, nil)
		move(false, ErrConflict)
		p.wantRule(mac, "homebrew-current", RuleUnknown, ReasonReferenceMissing)
		audited(round-1, round)
		move(true, nil)
		move(true, ErrConflict)
		p.wantRule(mac, "homebrew-current", RuleSwitchedOff, ReasonSwitchedOff)
		audited(round, round)
	}
}

func TestPostureReadRequiresAuthoritativeAgentActivityForReporting(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	neverSeen := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	p.endpoint(neverSeen, "verified")
	reported := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	agent := p.endpoint(reported, "verified")
	p.exec(`UPDATE managed_endpoints SET first_authoritative_activity_at=last_seen_at WHERE id=$1`, agent)

	fleet, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		enrolment uuid.UUID
		state     RuleState
		reason    Reason
		evidence  int
	}{{neverSeen, RuleUnknown, ReasonFactMissing, 0}, {reported, RuleCompliant, ReasonSatisfied, 1}} {
		detail, err := p.service.Device(ctx, p.reader, tc.enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		for _, read := range []struct {
			name   string
			device Device
		}{{"fleet", fleetDevice(t, fleet, tc.enrolment)}, {"detail", detail.Device}} {
			got := ruleOf(t, read.device, "agent-reporting")
			if got.State != tc.state || got.Reason != tc.reason || len(got.Evidence) != tc.evidence {
				t.Errorf("%s agent-reporting=%+v, want %s/%s with %d evidence items", read.name, got, tc.state, tc.reason, tc.evidence)
			}
		}
	}
}

// Reports and exports read the Homebrew rules alone. Each result is the one
// the fleet verdict shows, under scoping, switches and both exception kinds.
func TestHomebrewResultsMatchTheFleetVerdict(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	silent := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	agent := p.endpoint(silent, "verified")
	p.agentSeen(agent, 30*24*time.Hour)
	excepted := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	waived := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	scoped := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Hour})
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: excepted.String(), RuleID: "agent-reporting", ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	group := p.group("Waived", []uuid.UUID{waived})
	if _, err := p.service.GrantCohort(ctx, p.owner, CohortGrantRequest{GroupID: group.String(), GroupRevision: 1, PolicyID: "macos", RuleID: "critical-vulnerabilities", ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	limited := p.group("Scoped", []uuid.UUID{scoped})
	if _, err := p.service.CreateCheckPolicy(ctx, p.owner, CheckPolicyRequest{Name: "Reporting only", Platform: "macos", RuleIDs: []string{"firewall", "agent-reporting"}, GroupIDs: []string{limited.String()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "homebrew-policy-conformance", true); err != nil {
		t.Fatal(err)
	}
	// Two devices a page, so the keyset walk crosses pages.
	limits := p.service.limits
	limits.FleetDevices = 2
	tx, err := p.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	results, err := HomebrewResults(ctx, tx, limits)
	if err != nil || len(results) != 4 {
		t.Fatalf("results = %+v, %v", results, err)
	}
	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range results {
		device := fleetDevice(t, view, uuid.MustParse(result.EnrolmentID))
		var want []RuleResult
		for _, rule := range device.Verdict.Rules {
			if slices.Contains(HomebrewRuleIDs, rule.RuleID) {
				want = append(want, rule)
			}
		}
		if len(result.Rules) != len(want) || result.PolicyVersion != device.Verdict.PolicyVersion {
			t.Fatalf("%s rules = %+v, want %+v", result.EnrolmentID, result.Rules, want)
		}
		for i, rule := range result.Rules {
			if rule.RuleID != want[i].RuleID || rule.State != want[i].State || rule.Reason != want[i].Reason {
				t.Fatalf("%s %+v, want %+v", result.EnrolmentID, rule, want[i])
			}
		}
		if linked := result.AgentID != nil; linked != (result.EnrolmentID == silent.String()) {
			t.Fatalf("%s agent = %v", result.EnrolmentID, result.AgentID)
		}
	}
	if len(fleetDevice(t, view, scoped).Verdict.Rules) != 2 {
		t.Fatal("the scoped Mac was not scoped")
	}
}
