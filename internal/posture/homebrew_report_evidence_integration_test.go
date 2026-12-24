package posture

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestHomebrewResultsUseCurrentInventoryAcceptance(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute})
	agent := p.endpoint(mac, "verified")
	p.exec(`UPDATE managed_endpoints SET first_authoritative_activity_at = last_seen_at WHERE id = $1`, agent)

	// The current inventory was collected outside the initial freshness bound
	// but accepted within it. An older package-history row and a later accepted
	// out-of-order report both name a newer Homebrew release.
	const rule = "homebrew-current"
	now := time.Now().UTC().Truncate(time.Second)
	accepted := now.Add(-2 * time.Hour)
	current, history, outOfOrder := uuid.New(), uuid.New(), uuid.New()
	for _, item := range []struct {
		id                  uuid.UUID
		collected, accepted time.Time
		version, outcome    string
	}{
		{history, now.Add(-9 * time.Hour), now.Add(-8 * time.Hour), "7.0.0", "baseline"},
		{current, now.Add(-6 * time.Hour), accepted, "6.0.9", "advanced-unchanged"},
		{outOfOrder, now.Add(-10 * time.Hour), now.Add(-time.Hour), "7.0.0", "out-of-order"},
	} {
		p.exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES($1,$2,'gzip',1,$3)`, agent, item.id[:], item.accepted)
		p.exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
VALUES($1,$2,$3,$4,$3,$4,'test',$5,'hash',$6,$7,$8)`, agent, item.id, item.collected, item.accepted, item.version, item.id[:], item.id != outOfOrder, item.outcome)
	}
	p.exec(`UPDATE homebrew_inventory_observations SET last_seen_collected_at=$3,last_seen_accepted_at=$4 WHERE device_id=$1 AND observation_id=$2`, agent, history, now.Add(-6*time.Hour), accepted)
	p.exec(`INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES($1,$2,$3,$4,'hash','[]'::jsonb,$5)`, agent, current, history, now.Add(-6*time.Hour), accepted)
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", rule, false); err != nil {
		t.Fatal(err)
	}
	p.setting("compliance.minimumHomebrewVersion", `"6.0.14"`)
	p.setting("notifications.endpointStoppedReportingSeconds", "14400")

	assertReportRule := func(state RuleState, reason Reason, observed bool) {
		t.Helper()
		tx, err := p.h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		results, err := HomebrewResults(ctx, tx, p.service.limits)
		if err != nil || len(results) != 1 || results[0].EnrolmentID != mac.String() {
			t.Fatalf("Homebrew results = %+v, %v; want the enrolled Mac", results, err)
		}
		got := ruleResult(t, Verdict{Rules: results[0].Rules}, rule)
		if got.State != state || got.Reason != reason {
			t.Fatalf("report %s = %s/%s; want %s/%s", rule, got.State, got.Reason, state, reason)
		}
		if len(got.Evidence) != 1 {
			t.Fatalf("report evidence = %+v; want one inventory observation", got.Evidence)
		}
		item := got.Evidence[0]
		if item.Source != "homebrew-inventory" || !item.ObservedAt.Equal(accepted) || item.Observed == nil || *item.Observed != observed {
			t.Fatalf("report evidence = %+v; want current inventory accepted at %v with observed=%t", item, accepted, observed)
		}
	}
	assertReportRule(RuleNonCompliant, ReasonValueMismatch, false)
	p.setting("compliance.minimumHomebrewVersion", `"6.0.9"`)
	assertReportRule(RuleCompliant, ReasonSatisfied, true)
	p.setting("notifications.endpointStoppedReportingSeconds", "3600")
	assertReportRule(RuleStale, ReasonFactStale, true)
}
