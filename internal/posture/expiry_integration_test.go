package posture

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPostureNotificationExpiryCustodyAndActivation(t *testing.T) {
	t.Parallel()
	p := startPostureFreshActivation(t)
	ctx := t.Context()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")})
	retired := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute})
	old := uuid.New()
	p.exec(`INSERT INTO posture_exceptions(id,enrolment_id,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,'macos','firewall',$3,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')`, old, mac, p.owner.UserID)
	liveGroup := p.group("Private group name canary", []uuid.UUID{mac})
	oldRevision := p.group("Old revision", []uuid.UUID{mac})
	detached := p.group("Recreated cohort", []uuid.UUID{mac})
	expires := time.Now().UTC().Add(5 * time.Second).Truncate(time.Second)
	grantCohort := func(group uuid.UUID) CohortExceptionRecord {
		t.Helper()
		g, err := p.service.GrantCohort(ctx, p.owner, CohortGrantRequest{GroupID: group.String(), GroupRevision: 1, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: expires})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	cohort := grantCohort(liveGroup)
	stale := grantCohort(oldRevision)
	gone := grantCohort(detached)
	p.revise(oldRevision, []uuid.UUID{mac}, nil)
	grant := func(id uuid.UUID, rule string) ExceptionRecord {
		t.Helper()
		g, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: id.String(), RuleID: rule, ExpiresAt: expires})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	revoked := grant(mac, "firewall")
	if _, err := p.service.Revoke(ctx, p.owner, mac.String(), revoked.ID); err != nil {
		t.Fatal(err)
	}
	dead := grant(retired, "firewall")
	p.exec(`UPDATE mdm_enrolments SET checked_out=true,enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, retired)
	// Switching a rule off changes evaluation, not the grant's immutable expiry.
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "storage-encryption", true); err != nil {
		t.Fatal(err)
	}
	waitPostureExpiry(t, p, expires)
	if _, err := p.h.ApplicationPool().Exec(ctx, `SELECT fleet_config_delete_resource('group',$1)`, detached); err != nil {
		t.Fatal(err)
	}
	p.group("Recreated cohort", []uuid.UUID{mac})
	p.service.limits.FleetDevices = 1 // exercise real keyset pages, including ineligible grants.
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.exception.expired' AND subject_id=$1 AND data->>'exceptionId'=$2 AND data->>'groupRevision'='1'`, liveGroup, cohort.ID); n != 1 {
		t.Fatalf("cohort expiry=%d", n)
	}
	for _, id := range []string{old.String(), stale.ID, gone.ID, revoked.ID, dead.ID} {
		if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.exception.expired' AND data->>'exceptionId'=$1`, id); n != 0 {
			t.Fatalf("ineligible grant %s produced %d expiries", id, n)
		}
	}
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "storage-encryption", false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.exception.expired'`); n != 1 {
		t.Fatalf("re-enable/retry produced %d expiry events", n)
	}
}

// Deferred commit failure occurs after the real producer has appended audit
// and outbox rows. All three durable effects, including the receipt, must roll back.
func TestPostureNotificationCommitFailureRollsBackRecoveryAndExpiry(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")})
	p.currentMacOS(mac)
	for _, r := range homebrewRules {
		if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", r, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	p.exec(`UPDATE mdm_inventory_facts SET value='true'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	p.exec(`CREATE FUNCTION fail_posture_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type IN ('posture.device.recovered','posture.exception.expired') THEN RAISE EXCEPTION 'posture commit fault'; END IF; RETURN NEW; END $$`)
	p.exec(`CREATE CONSTRAINT TRIGGER fail_posture_commit AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_posture_commit()`)
	recoveryOutboxBefore := p.count(`SELECT count(*) FROM outbox_events`)
	if _, err := p.service.Sweep(ctx); err == nil {
		t.Fatal("recovery committed through fault")
	}
	if n := p.count(`SELECT count(*) FROM posture_verdict_states WHERE enrolment_id=$1 AND state='non-compliant'`, mac); n != 1 {
		t.Fatal("failed recovery commit changed verdict")
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.device.recovered'`); n != 0 {
		t.Fatal("recovery audit escaped rollback")
	}
	if n := p.count(`SELECT count(*) FROM outbox_events`); n != recoveryOutboxBefore {
		t.Fatal("recovery outbox escaped rollback")
	}
	p.exec(`DROP TRIGGER fail_posture_commit ON audit_events`)
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(3 * time.Second).Truncate(time.Second)
	grant, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: mac.String(), RuleID: "firewall", ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	waitPostureExpiry(t, p, expires)
	p.exec(`CREATE CONSTRAINT TRIGGER fail_posture_commit AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_posture_commit()`)
	outboxBefore := p.count(`SELECT count(*) FROM outbox_events`)
	if _, err := p.service.Sweep(ctx); err == nil {
		t.Fatal("expiry committed through fault")
	}
	if n := p.count(`SELECT count(*) FROM posture_exception_expiry_receipts WHERE exception_id=$1`, grant.ID); n != 0 {
		t.Fatal("receipt escaped rollback")
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.exception.expired'`); n != 0 {
		t.Fatal("expiry audit escaped rollback")
	}
	if n := p.count(`SELECT count(*) FROM outbox_events`); n != outboxBefore {
		t.Fatal("outbox escaped rollback")
	}
	p.exec(`DROP TRIGGER fail_posture_commit ON audit_events`)
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := p.count(`SELECT count(*) FROM posture_exception_expiry_receipts WHERE exception_id=$1`, grant.ID); n != 1 {
		t.Fatal("retry did not retain one receipt")
	}
}
