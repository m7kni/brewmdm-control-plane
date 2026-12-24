package remediation

import (
	"context"
	"errors"
	"testing"
	"time"
)

type creator struct{ calls []UpgradeRequest }

func (c *creator) CreateUpgrade(_ context.Context, v UpgradeRequest) (string, error) {
	c.calls = append(c.calls, v)
	return "11111111-1111-4111-8111-111111111111", nil
}
func finding(now time.Time) Finding {
	return Finding{Ring: RingCanary, DeviceID: "device", AdvisoryID: "ADV", FindingID: "finding", PackageIdentity: "curl", State: "open", Severity: SeverityHigh, Confidence: .9, FirstSeenAt: now.Add(-7 * time.Hour), EvidenceAt: now.Add(-time.Hour)}
}

type ceilingCreator struct {
	creator
	held string
	err  error
}

func (c *ceilingCreator) CreateUpgrade(ctx context.Context, v UpgradeRequest) (string, error) {
	if v.FindingID == c.held {
		return "", c.err
	}
	return c.creator.CreateUpgrade(ctx, v)
}

// A version ceiling is a decision about one finding. It must not fail the wave,
// because a failed wave halts every automatic remediation.
func TestScheduleSkipsAHeldBackPackageAndContinuesTheWave(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	first, second := finding(now), finding(now)
	second.FindingID, second.DeviceID = "finding-2", "device-2"
	config := Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 1}}}
	c := &ceilingCreator{held: first.FindingID, err: ErrHeldBack}
	r, err := Schedule(context.Background(), now, config, nil, []Finding{first, second}, c)
	if err != nil || len(c.calls) != 1 || len(r.Decisions) != 2 || r.Decisions[0].Reason != "version-ceiling" || r.Decisions[0].OperationID != "" || r.Decisions[1].Outcome != "created" {
		t.Fatalf("held schedule = %#v, %v; calls=%d", r, err, len(c.calls))
	}
	// Any other refusal still fails the wave.
	other := errors.New("other refusal")
	if _, err := Schedule(context.Background(), now, config, nil, []Finding{first}, &ceilingCreator{held: first.FindingID, err: other}); !errors.Is(err, other) {
		t.Fatalf("other refusal = %v", err)
	}
}

// This test is deliberately written as the feature's safety property: a
// default configuration cannot create any operation, regardless of candidates.
func TestScheduleDefaultsNeverCreateAnyOperation(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	r, e := Schedule(context.Background(), now, Configuration{}, nil, []Finding{finding(now)}, c)
	if e != nil || len(c.calls) != 0 || len(r.Decisions) != 1 || r.Decisions[0].Reason != "global-disabled" {
		t.Fatalf("default schedule = %#v, %v; calls=%d", r, e, len(c.calls))
	}
}
func TestScheduleRequiresExplicitRingAndCreatesOnlyBoundedUpgradeRequests(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	f := finding(now)
	if _, e := Schedule(context.Background(), now, Configuration{GlobalEnabled: true}, nil, []Finding{f}, c); e != nil || len(c.calls) != 0 {
		t.Fatalf("global-only schedule err=%v calls=%d", e, len(c.calls))
	}
	f2 := f
	f2.FindingID = "finding-2"
	f2.DeviceID = "device-2"
	r, e := Schedule(context.Background(), now, Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 1}}}, nil, []Finding{f, f2}, c)
	if e != nil || len(c.calls) != 1 || r.Decisions[0].Outcome != "created" || r.Decisions[1].Reason != "rate-limited" {
		t.Fatalf("bounded schedule = %#v, %v; calls=%#v", r, e, c.calls)
	}
}

func TestScheduleRefusesEarlyRingUntilPredecessorOutcomesSucceed(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	f := finding(now)
	f.Ring = RingEarly
	f.PromotionReady = true
	f.PredecessorCompletedAt = now.Add(-7 * time.Hour)
	r, e := Schedule(context.Background(), now, Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingEarly: {Enabled: true, WaveLimit: 1}}}, nil, []Finding{f}, c)
	if e != nil || len(c.calls) != 0 || len(r.Decisions) != 1 || r.Decisions[0].Reason != "predecessor-outcome-incomplete" {
		t.Fatalf("predecessor outcome gate = %#v, %v; calls=%d", r, e, len(c.calls))
	}
}

func TestScheduleRefusesEarlyRingUntilPredecessorDwellElapses(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	f := finding(now)
	f.Ring = RingEarly
	f.PromotionReady = true
	f.PredecessorOutcomesSatisfied = true
	f.PredecessorCompletedAt = now.Add(-time.Hour)
	r, e := Schedule(context.Background(), now, Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingEarly: {Enabled: true, WaveLimit: 1}}}, nil, []Finding{f}, c)
	if e != nil || len(c.calls) != 0 || len(r.Decisions) != 1 || r.Decisions[0].Reason != "predecessor-dwell-incomplete" {
		t.Fatalf("predecessor dwell gate = %#v, %v; calls=%d", r, e, len(c.calls))
	}
}
func TestScheduleManualHaltRefusesCandidate(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	halt := Configuration{GlobalEnabled: true, Halted: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 3}}}
	if r, e := Schedule(context.Background(), now, halt, nil, []Finding{finding(now)}, c); e != nil || len(c.calls) != 0 || r.Decisions[0].Reason != "halted" {
		t.Fatalf("halt = %#v,%v", r, e)
	}
}

func TestScheduleConcurrentExclusionRefusesCandidate(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	f := finding(now)
	config := Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 2, RateWindow: 24 * time.Hour}}}
	r, e := Schedule(context.Background(), now, config, []PriorAction{{Ring: RingCanary, DeviceID: f.DeviceID, PackageIdentity: f.PackageIdentity, CreatedAt: now.Add(-time.Hour)}}, []Finding{f}, c)
	if e != nil || len(c.calls) != 0 || r.Decisions[0].Reason != "concurrent-exclusion" {
		t.Fatalf("concurrent exclusion = %#v, %v; calls=%d", r, e, len(c.calls))
	}
}

func TestScheduleStaleCandidateRefusesCandidate(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	f := finding(now)
	f.EvidenceAt = now.Add(-25 * time.Hour)
	r, e := Schedule(context.Background(), now, Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 1}}}, nil, []Finding{f}, c)
	if e != nil || len(c.calls) != 0 || r.Decisions[0].Reason != "stale-evidence" {
		t.Fatalf("stale candidate = %#v, %v; calls=%d", r, e, len(c.calls))
	}
}

func TestScheduleLowConfidenceCandidateRefusesCandidate(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	f := finding(now)
	f.Confidence = .79
	r, e := Schedule(context.Background(), now, Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 1}}}, nil, []Finding{f}, c)
	if e != nil || len(c.calls) != 0 || r.Decisions[0].Reason != "confidence-ineligible" {
		t.Fatalf("low confidence candidate = %#v, %v; calls=%d", r, e, len(c.calls))
	}
}

func TestScheduleProviderUnavailableCandidateRefusesCandidate(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	f := finding(now)
	f.ProviderUnavailable = true
	r, e := Schedule(context.Background(), now, Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 1}}}, nil, []Finding{f}, c)
	if e != nil || len(c.calls) != 0 || r.Decisions[0].Reason != "provider-unavailable" {
		t.Fatalf("provider unavailable candidate = %#v, %v; calls=%d", r, e, len(c.calls))
	}
}

func TestScheduleKnownExploitedCanMeetConfiguredThresholdWithoutBypassingRingGates(t *testing.T) {
	now := time.Now().UTC()
	f := finding(now)
	f.Severity = SeverityMedium
	f.KnownExploited = true
	c := &creator{}
	config := Configuration{GlobalEnabled: true, RemediateKnownExploited: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 1}}}
	result, err := Schedule(context.Background(), now, config, nil, []Finding{f}, c)
	if err != nil || len(c.calls) != 1 || result.Decisions[0].Reason != "eligible" {
		t.Fatalf("KEV schedule = %#v calls=%#v err=%v", result, c.calls, err)
	}
	f.Ring = RingEarly
	f.PromotionReady = false
	c = &creator{}
	config.Rings = map[Ring]RingSetting{RingEarly: {Enabled: true, WaveLimit: 1}}
	result, err = Schedule(context.Background(), now, config, nil, []Finding{f}, c)
	if err != nil || len(c.calls) != 0 || result.Decisions[0].Reason != "promotion-not-ready" {
		t.Fatalf("KEV ring gate = %#v calls=%#v err=%v", result, c.calls, err)
	}
}

func TestScheduleRateWindowRolloverAllowsCandidate(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	config := Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 1, RateWindow: time.Hour}}}
	r, e := Schedule(context.Background(), now, config, []PriorAction{{Ring: RingCanary, DeviceID: "other", PackageIdentity: "other", CreatedAt: now.Add(-time.Hour - time.Nanosecond)}}, []Finding{finding(now)}, c)
	if e != nil || len(c.calls) != 1 || r.Decisions[0].Outcome != "created" {
		t.Fatalf("rate window rollover = %#v, %v; calls=%d", r, e, len(c.calls))
	}
}

func TestScheduleCompetingFindingRecordsExclusion(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	c := &creator{}
	first := finding(now)
	second := first
	second.FindingID = "competing-finding"
	second.AdvisoryID = "ADV-2"
	r, e := Schedule(context.Background(), now, Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 2}}}, nil, []Finding{first, second}, c)
	if e != nil || len(c.calls) != 1 || len(r.Decisions) != 2 || r.Decisions[0].FindingID != "competing-finding" || r.Decisions[0].Reason != "concurrent-exclusion" {
		t.Fatalf("competing finding = %#v, %v; calls=%d", r, e, len(c.calls))
	}
}

// A finding on a device that takes no operation must not fail the wave.
func TestScheduleSkipsAnUnsupportedPlatformAndContinuesTheWave(t *testing.T) {
	now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	first, second := finding(now), finding(now)
	second.FindingID, second.DeviceID = "finding-2", "device-2"
	config := Configuration{GlobalEnabled: true, Rings: map[Ring]RingSetting{RingCanary: {Enabled: true, WaveLimit: 1}}}
	c := &ceilingCreator{held: first.FindingID, err: ErrPlatformUnsupported}
	r, err := Schedule(context.Background(), now, config, nil, []Finding{first, second}, c)
	if err != nil || len(c.calls) != 1 || len(r.Decisions) != 2 || r.Decisions[0].Reason != "platform-unsupported" || r.Decisions[1].Outcome != "created" {
		t.Fatalf("schedule = %#v, %v; calls=%d", r, err, len(c.calls))
	}
}
