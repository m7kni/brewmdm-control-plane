package posture

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const (
	evidencePeriodKey = "compliance.evidenceMaximumAgeSeconds"
	offlinePeriodKey  = "compliance.offlineDeadlineSeconds"
)

// savePeriod saves one period as an administrator does, through the settings
// store, at the revision read from it.
func (p postureHarness) savePeriod(key string, period time.Duration, revision int64) error {
	p.t.Helper()
	value, err := json.Marshal(int64(period / time.Second))
	if err != nil {
		p.t.Fatal(err)
	}
	_, err = runtimesettings.NewStore(p.h.ApplicationPool(), runtimesettings.Shipped).Update(context.Background(), p.owner, key, value, revision)
	return err
}

func (p postureHarness) mustSavePeriod(key string, period time.Duration, revision int64) {
	p.t.Helper()
	if err := p.savePeriod(key, period, revision); err != nil {
		p.t.Fatalf("save %s = %s at revision %d: %v", key, period, revision, err)
	}
}

// onlySecurityInfoRules leaves a Mac judged on the rules SecurityInfo answers.
func (p postureHarness) onlySecurityInfoRules() {
	p.t.Helper()
	for _, rule := range append([]string{"os-current"}, homebrewRules...) {
		if _, err := p.service.SetRuleSwitch(context.Background(), p.owner, "macos", rule, true); err != nil {
			p.t.Fatal(err)
		}
	}
}

// record fixes a device's recorded observation time and last contact.
func (p postureHarness) record(enrolment uuid.UUID, observedAt, lastSeen time.Time) {
	p.t.Helper()
	p.exec(`UPDATE mdm_inventory_facts SET observed_at=$2 WHERE enrolment_id=$1`, enrolment, observedAt)
	p.exec(`UPDATE mdm_enrolments SET last_seen_at=$2 WHERE id=$1`, enrolment, lastSeen)
}

// recorded reads the observation time and last contact back.
func (p postureHarness) recorded(enrolment uuid.UUID) [2]time.Time {
	p.t.Helper()
	var read [2]time.Time
	if err := p.h.MigrationPool().QueryRow(context.Background(), `SELECT max(fact.observed_at), max(enrolment.last_seen_at) FROM mdm_enrolments enrolment JOIN mdm_inventory_facts fact ON fact.enrolment_id = enrolment.id WHERE enrolment.id=$1`, enrolment).Scan(&read[0], &read[1]); err != nil {
		p.t.Fatal(err)
	}
	return read
}

// verdictAt evaluates one device at a fixed clock, with the saved policy.
func (p postureHarness) verdictAt(service *Service, enrolment uuid.UUID, at time.Time) Verdict {
	p.t.Helper()
	ctx := context.Background()
	var evaluated []Device
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, deviceColumns+` AND enrolment.id = $2`, policyPlatforms(), enrolment)
		if err != nil {
			return err
		}
		devices, err := scanDevices(rows)
		if err != nil {
			return err
		}
		switches, err := readSwitches(ctx, tx)
		if err != nil {
			return err
		}
		limits, err := readLimits(ctx, tx)
		if err != nil {
			return err
		}
		evaluated, err = service.evaluate(ctx, tx, at, devices, switches, limits)
		return err
	})
	if err != nil || len(evaluated) != 1 {
		p.t.Fatalf("evaluate at %s = %d devices, %v", at, len(evaluated), err)
	}
	return evaluated[0].Verdict
}

// restarted is a second process: a new pool, settings store and service over
// the same database, sharing nothing with the first.
func (p postureHarness) restarted() *Service {
	p.t.Helper()
	pool, err := pgxpool.NewWithConfig(context.Background(), p.h.ApplicationPool().Config().Copy())
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(pool.Close)
	service, err := NewService(pool, p.service.limits)
	if err != nil {
		p.t.Fatal(err)
	}
	return service
}

func TestPosturePeriodsDecideEachSideOfTheirThreshold(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	p.onlySecurityInfoRules()
	clock := time.Now().UTC().Truncate(time.Second)
	passing := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	failing := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	silent := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})

	check := func(stage string, service *Service, evidence, offline time.Duration) {
		t.Helper()
		want := func(name string, enrolment uuid.UUID, factAge, unseen time.Duration, state State, reason Reason) {
			t.Helper()
			p.record(enrolment, clock.Add(-factAge), clock.Add(-unseen))
			if got := p.verdictAt(service, enrolment, clock); got.State != state || got.Reason != reason {
				t.Fatalf("%s: %s = %s/%s, want %s/%s", stage, name, got.State, got.Reason, state, reason)
			}
		}
		want("evidence at the bound", passing, evidence, time.Minute, StateCompliant, ReasonSwitchedOff)
		want("evidence past the bound", passing, evidence+time.Second, time.Minute, StateStale, ReasonFactStale)
		// A measured failure is a failure only while its evidence is current;
		// past the bound nothing is known, and it is never reported as a failure.
		want("failure at the bound", failing, evidence, time.Minute, StateNonCompliant, ReasonValueMismatch)
		want("failure past the bound", failing, evidence+time.Second, time.Minute, StateStale, ReasonFactStale)
		// No evidence at all stays unknown whatever the periods are.
		want("no evidence", silent, time.Minute, time.Minute, StateUnknown, ReasonFactMissing)
		// The deadline is judged on last contact alone.
		want("contact at the deadline", passing, time.Minute, offline, StateCompliant, ReasonSwitchedOff)
		want("contact past the deadline", passing, time.Minute, offline+time.Second, StateNonCompliant, ReasonDeviceOffline)
		// At the deadline old evidence is stale; only past it is the device
		// non-compliant for being offline.
		want("silent device at the deadline", failing, offline+time.Hour, offline, StateStale, ReasonFactStale)
		want("silent device past the deadline", failing, offline+time.Hour, offline+time.Second, StateNonCompliant, ReasonDeviceOffline)
	}
	check("untouched defaults", p.service, 24*time.Hour, 7*24*time.Hour)

	p.mustSavePeriod(evidencePeriodKey, 6*time.Hour, 0)
	check("shorter evidence", p.service, 6*time.Hour, 7*24*time.Hour)
	p.mustSavePeriod(offlinePeriodKey, 2*24*time.Hour, 0)
	check("shorter deadline", p.service, 6*time.Hour, 2*24*time.Hour)
	p.mustSavePeriod(offlinePeriodKey, 30*24*time.Hour, 1)
	p.mustSavePeriod(evidencePeriodKey, 10*24*time.Hour, 1)
	check("longer periods", p.service, 10*24*time.Hour, 30*24*time.Hour)

	// A refused save changes nothing: an evidence period past the deadline, a
	// deadline inside the evidence period, and a save at an old revision.
	for name, refused := range map[string]struct {
		key      string
		period   time.Duration
		revision int64
		want     error
	}{
		"evidence past the deadline":   {evidencePeriodKey, 30*24*time.Hour + time.Second, 2, runtimesettings.ErrInvalidValue},
		"deadline inside the evidence": {offlinePeriodKey, 10*24*time.Hour - time.Second, 2, runtimesettings.ErrInvalidValue},
		"stale evidence edit":          {evidencePeriodKey, time.Hour, 1, runtimesettings.ErrConflict},
		"stale deadline edit":          {offlinePeriodKey, 40 * 24 * time.Hour, 1, runtimesettings.ErrConflict},
	} {
		if err := p.savePeriod(refused.key, refused.period, refused.revision); !errors.Is(err, refused.want) {
			t.Fatalf("%s: %v, want %v", name, err, refused.want)
		}
	}
	check("after refused saves", p.service, 10*24*time.Hour, 30*24*time.Hour)
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='settings.runtime.changed' AND data->>'key' LIKE 'compliance.%'`); n != 4 {
		t.Fatalf("audit facts = %d, want one for each of the four accepted saves", n)
	}

	// The saved policy is the next process's policy.
	check("after a restart", p.restarted(), 10*24*time.Hour, 30*24*time.Hour)
}

func TestPostureFleetUsesRecentMDMCommandContact(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	p.onlySecurityInfoRules()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: 8 * 24 * time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	verdict := func() Verdict {
		t.Helper()
		view, err := p.service.Fleet(ctx, p.reader)
		if err != nil || len(view.Devices) != 1 {
			t.Fatalf("posture fleet: %d devices, %v", len(view.Devices), err)
		}
		return view.Devices[0].Verdict
	}
	if got := verdict(); got.Reason != ReasonDeviceOffline {
		t.Fatalf("old check-in with no command contact: %+v", got)
	}
	seen := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	p.exec(`INSERT INTO mdm_enrolment_connects(enrolment_id,last_connect_at) VALUES($1,$2)`, mac, seen)
	if got := verdict(); got.State != StateCompliant || got.LastSeenAt == nil || !got.LastSeenAt.Equal(seen) {
		t.Fatalf("recent MDM-only command contact: %+v", got)
	}
}

func TestPosturePeriodsNeverWaiveOrOutliveAnException(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	p.onlySecurityInfoRules()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: mac.String(), RuleID: "storage-encryption", ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	want := func(stage string, at time.Time, state State, reason Reason) {
		t.Helper()
		if got := p.verdictAt(p.service, mac, at); got.State != state || got.Reason != reason {
			t.Fatalf("%s = %s/%s, want %s/%s", stage, got.State, got.Reason, state, reason)
		}
	}
	// The failing evidence is twelve hours old at the exception's expiry.
	p.record(mac, expires.Add(-12*time.Hour), expires.Add(-time.Hour))
	want("in force, default periods", expires.Add(-time.Second), StateCompliant, ReasonExcepted)
	want("expired, default periods", expires, StateNonCompliant, ReasonValueMismatch)
	p.mustSavePeriod(evidencePeriodKey, 6*time.Hour, 0)
	// The other rules' evidence is now stale; the excepted rule stays excepted
	// until its own expiry and is then stale like them, never a failure.
	for _, at := range []struct {
		time  time.Time
		state RuleState
	}{{expires.Add(-time.Second), RuleExcepted}, {expires, RuleStale}} {
		if got := ruleOf(t, Device{Verdict: p.verdictAt(p.service, mac, at.time)}, "storage-encryption"); got.State != at.state {
			t.Fatalf("edited periods at %s = %s/%s, want %s", at.time, got.State, got.Reason, at.state)
		}
	}
	p.mustSavePeriod(evidencePeriodKey, 24*time.Hour, 1)
	want("in force again", expires.Add(-time.Second), StateCompliant, ReasonExcepted)
	want("still expired", expires, StateNonCompliant, ReasonValueMismatch)
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "storage-encryption", true); err != nil {
		t.Fatal(err)
	}
}

// Device detail, fleet counts, the report and export rows and the notification
// sweep read the same saved policy, and an edit leaves every record as it was.
func TestPosturePeriodEditReachesEveryConsumerWithoutTouchingRecords(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	p.onlySecurityInfoRules()
	// The critical vulnerability rule is back on: its stalled refresh has its
	// own bound, which no evidence period may lengthen.
	const advisoryRule = "critical-vulnerabilities"
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", advisoryRule, false); err != nil {
		t.Fatal(err)
	}
	stalled := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	agent := p.endpoint(stalled, "verified")
	p.refresh(agent, "zero-findings", "")
	p.exec(`UPDATE advisory_refreshes SET completed_at=completed_at-interval '73 hours', provider_as_of=provider_as_of-interval '73 hours', inventory_as_of=inventory_as_of-interval '73 hours'`)
	quiet := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: 6 * 24 * time.Hour, factAge: 30 * time.Hour, facts: goodMacFacts("true")})
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: quiet.String(), RuleID: advisoryRule, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)}); err != nil {
		t.Fatal(err)
	}
	before := p.recorded(quiet)

	want := func(stage string, evidence, offline time.Duration, state State, reason Reason, counts Counts) {
		t.Helper()
		fleet, err := p.service.Fleet(ctx, p.reader)
		if err != nil {
			t.Fatal(err)
		}
		device, err := p.service.Device(ctx, p.reader, quiet.String())
		if err != nil {
			t.Fatal(err)
		}
		listed := fleetDevice(t, fleet, quiet).Verdict
		if listed.State != state || listed.Reason != reason || device.Device.Verdict.State != state || device.Device.Verdict.Reason != reason {
			t.Fatalf("%s: fleet %s/%s, device %s/%s, want %s/%s", stage, listed.State, listed.Reason, device.Device.Verdict.State, device.Device.Verdict.Reason, state, reason)
		}
		if *fleet.Counts != counts {
			t.Fatalf("%s: counts = %+v, want %+v", stage, fleet.Counts, counts)
		}
		for name, limits := range map[string]Limits{"fleet": fleet.Limits, "device": device.Limits} {
			if limits != (Limits{FactMaxAge: evidence, OfflineNonCompliant: offline}) {
				t.Fatalf("%s: %s states the periods %+v, want %s and %s", stage, name, limits, evidence, offline)
			}
		}
		var results []HomebrewResult
		if err := store.WithTx(ctx, p.service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			var err error
			results, err = HomebrewResults(ctx, tx, p.service.limits)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, result := range results {
			for _, rule := range result.Rules {
				shown := ruleOf(t, fleetDevice(t, fleet, uuid.MustParse(result.EnrolmentID)), rule.RuleID)
				if rule.State != shown.State || rule.Reason != shown.Reason {
					t.Fatalf("%s: report %s = %s/%s, fleet %s/%s", stage, rule.RuleID, rule.State, rule.Reason, shown.State, shown.Reason)
				}
			}
		}
		if len(results) != 2 {
			t.Fatalf("%s: report lists %d Macs, want 2", stage, len(results))
		}
		// A stalled advisory refresh is stale however long device evidence
		// counts as current.
		if rule := ruleOf(t, fleetDevice(t, fleet, stalled), advisoryRule); rule.State != RuleStale || rule.Reason != ReasonFactStale {
			t.Fatalf("%s: stalled refresh = %s/%s, want stale", stage, rule.State, rule.Reason)
		}
		if after := p.recorded(quiet); !after[0].Equal(before[0]) || !after[1].Equal(before[1]) {
			t.Fatalf("%s: recorded observation and contact moved from %v to %v", stage, before, after)
		}
	}
	sweep := func(stage string, transitions, nonCompliant, recovered int) {
		t.Helper()
		if n, err := p.service.Sweep(ctx); err != nil || n != transitions {
			t.Fatalf("%s: sweep = %d, %v; want %d", stage, n, err, transitions)
		}
		for event, total := range map[string]int{"posture.device.non-compliant": nonCompliant, "posture.device.recovered": recovered} {
			if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type=$1 AND subject_id=$2`, event, quiet); n != total {
				t.Fatalf("%s: %s facts = %d, want %d", stage, event, n, total)
			}
		}
	}

	want("defaults", 24*time.Hour, 7*24*time.Hour, StateStale, ReasonFactStale, Counts{Stale: 2})
	sweep("defaults", 0, 0, 0)

	// Longer evidence: the same thirty-hour-old reports now satisfy the rules.
	p.mustSavePeriod(evidencePeriodKey, 5*24*time.Hour, 0)
	want("longer evidence", 5*24*time.Hour, 7*24*time.Hour, StateCompliant, ReasonExcepted, Counts{Compliant: 1, Stale: 1})
	sweep("longer evidence", 0, 0, 0)

	// A shorter deadline: the same last contact is now past it.
	p.mustSavePeriod(offlinePeriodKey, 5*24*time.Hour, 0)
	want("shorter deadline", 5*24*time.Hour, 5*24*time.Hour, StateNonCompliant, ReasonDeviceOffline, Counts{NonCompliant: 1, Stale: 1})
	sweep("shorter deadline", 1, 1, 0)
	sweep("shorter deadline again", 0, 1, 0)

	p.mustSavePeriod(offlinePeriodKey, 60*24*time.Hour, 1)
	want("longer deadline", 5*24*time.Hour, 60*24*time.Hour, StateCompliant, ReasonExcepted, Counts{Compliant: 1, Stale: 1})
	sweep("longer deadline", 1, 1, 1)

	// Short evidence makes the device stale, which is not a measured failure:
	// nobody is told it became non-compliant.
	p.mustSavePeriod(evidencePeriodKey, time.Hour+30*time.Minute, 1)
	want("short evidence", time.Hour+30*time.Minute, 60*24*time.Hour, StateStale, ReasonFactStale, Counts{Stale: 2})
	sweep("short evidence", 0, 1, 1)
}

// A stored pair that no longer satisfies the manifest's order is never applied:
// both shipped defaults hold until an administrator saves a valid pair.
func TestPosturePeriodsIgnoreAStoredPairOutOfOrder(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	p.setting(evidencePeriodKey, "864000")
	p.setting(offlinePeriodKey, "172800")
	view, err := p.service.Fleet(context.Background(), p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if view.Limits != (Limits{FactMaxAge: 24 * time.Hour, OfflineNonCompliant: 7 * 24 * time.Hour}) {
		t.Fatalf("periods = %+v, want the shipped defaults", view.Limits)
	}
}
