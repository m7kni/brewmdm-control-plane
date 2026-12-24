package posture

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// unprovenProjection stores a declarative status projection the device's
// current authentication generation cannot prove: its applied report belongs
// to another generation, so reading the device's typed facts fails.
func (p postureHarness) unprovenProjection(enrolment uuid.UUID) {
	p.t.Helper()
	ctx := context.Background()
	pool := p.h.MigrationPool()
	report := uuid.New()
	raw, err := json.Marshal(statusfacts.Unreported())
	if err != nil {
		p.t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,sha256($3),gen_random_uuid())`, report, enrolment, []byte(report.String())); err != nil {
		p.t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at,authentication_generation)
 SELECT $1,$2,$3,$4,clock_timestamp(),device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$1`, enrolment, statusfacts.CurrentSchemaVersion, raw, report); err != nil {
		p.t.Fatal(err)
	}
}

// A device whose declarative status cannot be read has evaluation errors on
// exactly the rules that rest on it, never a pass, and every other device is
// still evaluated. The sweep records it as a non-decisive state and notifies
// nothing.
func TestPostureDeviceWithUnreadableInputsIsAnEvaluationErrorAlone(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	broken := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	failing := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	// Every rule of the broken Mac is set aside, so without the error it would
	// read as compliant with exceptions.
	for _, rule := range append([]string{"system-integrity-protection", "storage-encryption", "firewall", "os-current", "homebrew-current"}, homebrewRules...) {
		if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: broken.String(), RuleID: rule, ExpiresAt: expires}); err != nil {
			t.Fatalf("grant %s: %v", rule, err)
		}
	}
	p.unprovenProjection(broken)

	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatalf("one unreadable device failed the whole fleet read: %v", err)
	}
	got := fleetDevice(t, view, broken).Verdict
	if got.State != State("evaluation-error") || got.Reason != Reason("evaluation-failed") {
		t.Fatalf("broken device = %s/%s, want evaluation-error/evaluation-failed", got.State, got.Reason)
	}
	for _, rule := range got.Rules {
		// FileVault is read in part from the declarative status document, and
		// OS currency reads the Mac's hardware identifier from it; the other
		// rules rest on readable inputs and keep their exceptions.
		wantError := rule.RuleID == "storage-encryption" || rule.RuleID == "os-current"
		if rule.RuleID == "homebrew-current" {
			if rule.State != RuleSwitchedOff {
				t.Fatalf("rule %s = %s, want its shipped position", rule.RuleID, rule.State)
			}
			continue
		}
		if (rule.State == RuleState("evaluation-error")) != wantError || (wantError && rule.Exception != nil) || (!wantError && rule.State != RuleExcepted) {
			t.Fatalf("rule %s = %s with exception %v", rule.RuleID, rule.State, rule.Exception)
		}
	}
	if other := fleetDevice(t, view, failing).Verdict; other.State != StateNonCompliant || other.Reason != ReasonValueMismatch {
		t.Fatalf("the other device = %s/%s, want non-compliant/value-mismatch", other.State, other.Reason)
	}
	counts, err := json.Marshal(view.Counts)
	if err != nil || string(counts) != `{"compliant":0,"nonCompliant":1,"stale":0,"unknown":0,"evaluationError":1}` {
		t.Fatalf("counts = %s", counts)
	}
	device, err := p.service.Device(ctx, p.reader, broken.String())
	if err != nil || device.Device.Verdict.State != State("evaluation-error") || len(device.Exceptions) != 8 {
		t.Fatalf("device view = %+v, %v", device.Device.Verdict, err)
	}

	if n, err := p.service.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("baseline sweep = %d, %v", n, err)
	}
	if n := p.count(`SELECT count(*) FROM posture_verdict_states WHERE enrolment_id=$1 AND state='evaluation-error' AND decisive_state IS NULL`, broken); n != 1 {
		t.Fatal("the sweep did not record the evaluation error as a non-decisive state")
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.device.non-compliant' AND subject_id=$1`, broken); n != 0 {
		t.Fatalf("an evaluation error raised %d non-compliance notifications", n)
	}
}

// An unreadable input never hides a proven failure: a Mac with SIP off and an
// iPhone behind on its OS stay non-compliant while their declarative status
// cannot be read.
func TestPostureUnreadableInputsNeverHideNonCompliance(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	facts := goodMacFacts("true")
	facts["SecurityInfo/SecurityInfo/SystemIntegrityProtectionEnabled"] = "false"
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: facts})
	p.unprovenProjection(mac)
	// FileVault is read from SecurityInfo and declarative status; a readable
	// SecurityInfo report that proves it off still decides the rule.
	unencrypted := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	p.unprovenProjection(unencrypted)
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	p.osWitness(phone, "iPhone15,2", "26.7.1")
	p.seedIOSCatalogue()
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 0); err != nil {
		t.Fatal(err)
	}
	p.unprovenProjection(phone)

	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	macVerdict := fleetDevice(t, view, mac).Verdict
	if macVerdict.State != StateNonCompliant || macVerdict.Reason != ReasonValueMismatch || ruleOf(t, fleetDevice(t, view, mac), "system-integrity-protection").State != RuleNonCompliant || ruleOf(t, fleetDevice(t, view, mac), "storage-encryption").State != RuleState("evaluation-error") {
		t.Fatalf("mac = %+v, want non-compliant on SIP with FileVault an evaluation error", macVerdict)
	}
	if got := fleetDevice(t, view, unencrypted); got.Verdict.State != StateNonCompliant || ruleOf(t, got, "storage-encryption").State != RuleNonCompliant {
		t.Fatalf("unencrypted mac = %+v, want non-compliant on FileVault from SecurityInfo", got.Verdict)
	}
	phoneDevice := fleetDevice(t, view, phone)
	if phoneDevice.Verdict.State != StateNonCompliant || ruleOf(t, phoneDevice, "os-current").State != RuleNonCompliant {
		t.Fatalf("phone = %+v, want non-compliant on os-current", phoneDevice.Verdict)
	}
	for _, rule := range []string{"passcode-required", "passcode-compliance"} {
		if got := ruleOf(t, phoneDevice, rule); got.State != RuleState("evaluation-error") {
			t.Fatalf("phone %s = %+v, want an evaluation error", rule, got)
		}
	}
}

// A failure of the database itself is not a device's evaluation error: the
// read fails whole, as it did before evaluation errors existed.
func TestPostureSystemicReadFailureStillFailsTheWholeRead(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	if _, err := p.h.MigrationPool().Exec(ctx, `REVOKE SELECT ON mdm_enrolment_device_facts FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = p.h.MigrationPool().Exec(ctx, `GRANT SELECT ON mdm_enrolment_device_facts TO brewmdm_app`)
	}()
	if _, err := p.service.Fleet(ctx, p.reader); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("fleet read with a revoked table = %v, want unavailable", err)
	}
	if _, err := p.service.Sweep(ctx); err == nil {
		t.Fatal("the sweep ignored a revoked table")
	}
}
