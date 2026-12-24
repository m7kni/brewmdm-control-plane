package posture

import (
	"context"
	"sync"
	"testing"
	"time"
)

// Recovery must describe an actual persisted failure becoming a pass, not an
// unknown baseline or the last decisive state remembered across an unknown read.
func TestPostureNotificationRecoveryRequiresImmediatePersistedFailure(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")})
	passing := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("true")}) // passing baseline is silent too.
	// OS currency is kept out of the verdict, which rests on FileVault and the
	// switched rules: the passing Mac runs the current release, and the Mac
	// under test has an exception on os-current because the test replaces its
	// declarative status projection (where its hardware identifier lives).
	p.currentMacOS(passing)
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: mac.String(), RuleID: "os-current", ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)}); err != nil {
		t.Fatal(err)
	}
	for _, rule := range homebrewRules {
		if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", rule, true); err != nil {
			t.Fatal(err)
		}
	}
	sweep := func(want int) {
		t.Helper()
		n, err := p.service.Sweep(ctx)
		if err != nil || n != want {
			t.Fatalf("Sweep=%d,%v want %d", n, err, want)
		}
	}
	sweep(0)
	p.exec(`UPDATE mdm_inventory_facts SET value='true'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	sweep(1)
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.device.recovered' AND subject_id=$1`, mac); n != 1 {
		t.Fatalf("recoveries=%d want 1", n)
	}
	sweep(0)
	// Requiring agent evidence from a fixture with no agent makes the verdict
	// unknown, not recovered.
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "agent-reporting", false); err != nil {
		t.Fatal(err)
	}
	sweep(0)
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "agent-reporting", true); err != nil {
		t.Fatal(err)
	}
	sweep(0)
	// Failure -> stale -> compliant must not be labelled an immediate recovery.
	p.exec(`UPDATE mdm_inventory_facts SET value='false'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	sweep(1)
	p.exec(`UPDATE mdm_inventory_facts SET observed_at=clock_timestamp()-interval '48 hours' WHERE enrolment_id=$1`, mac)
	sweep(0)
	p.exec(`UPDATE mdm_inventory_facts SET value='true'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	p.exec(`UPDATE mdm_inventory_facts SET observed_at=clock_timestamp()-interval '1 hour' WHERE enrolment_id=$1`, mac)
	sweep(0)
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.device.recovered'`); n != 1 {
		t.Fatalf("false recovery: %d", n)
	}
	// A decoding/provenance error cannot be called a recovery, nor can the
	// subsequent pass be attributed to the older remembered failure.
	p.exec(`UPDATE mdm_inventory_facts SET value='false'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	sweep(1)
	p.exec(`UPDATE mdm_inventory_facts SET value='true'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	p.unprovenProjection(mac)
	sweep(0)
	if n := p.count(`SELECT count(*) FROM posture_verdict_states WHERE enrolment_id=$1 AND state='evaluation-error'`, mac); n != 1 {
		t.Fatal("fixture did not reach evaluation error")
	}
	p.exec(`DELETE FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, mac)
	sweep(0)
	// A later real direct recovery coalesces across concurrent producers.
	p.exec(`UPDATE mdm_inventory_facts SET value='false'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	sweep(1)
	p.exec(`UPDATE mdm_inventory_facts SET value='true'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = p.service.Sweep(ctx) }()
	}
	wg.Wait()
	sweep(0)
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.device.recovered'`); n != 2 {
		t.Fatalf("concurrent recovery count=%d", n)
	}
}

func waitPostureExpiry(t *testing.T, p postureHarness, at time.Time) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := p.h.MigrationPool().Exec(ctx, `SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM ($1::timestamptz-clock_timestamp()))))`, at); err != nil {
		t.Fatal(err)
	}
}

// This goes through Grant and Sweep and reads their actual audit/outbox rows.
// The grant is Owner policy intent: reauthentication does not erase that intent.
func TestPostureNotificationExpiryUsesStoredGrantAndDurableDedup(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")})
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(3 * time.Second).Truncate(time.Second)
	grant, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: mac.String(), RuleID: "storage-encryption", ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	p.exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, mac)
	view, err := p.service.Device(ctx, p.reader, mac.String())
	if err != nil {
		t.Fatal(err)
	}
	var honoured bool
	for _, r := range view.Device.Verdict.Rules {
		if r.RuleID == "storage-encryption" {
			honoured = r.Exception != nil && r.Exception.ID == grant.ID
		}
	}
	if !honoured {
		t.Fatal("reauthentication dropped the stable Owner grant")
	}
	waitPostureExpiry(t, p, expires)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = p.service.Sweep(ctx) }()
	}
	wg.Wait()
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.exception.expired' AND subject_id=$1 AND data->>'exceptionId'=$2`, mac, grant.ID); n != 1 {
		t.Fatalf("expiry events=%d want 1", n)
	}
	if n := p.count(`SELECT count(*) FROM outbox_events o JOIN audit_events a ON a.id::text=o.payload->>'auditEventId' WHERE a.event_type='posture.exception.expired' AND a.data->>'exceptionId'=$1 AND o.topic='audit.event-recorded'`, grant.ID); n != 1 {
		t.Fatalf("expiry wakeups=%d want 1", n)
	}
	// A new Service process must not reset activation or dedup state.
	service, err := NewService(p.h.ApplicationPool(), p.service.limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.exception.expired'`); n != 1 {
		t.Fatalf("restart duplicated expiry: %d", n)
	}
}
