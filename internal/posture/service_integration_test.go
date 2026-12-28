package posture

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type postureHarness struct {
	t       *testing.T
	h       *testdb.Harness
	service *Service
	owner   auth.Session
	reader  auth.Session
}

func startPosture(t *testing.T) postureHarness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return newPostureHarness(t, testdb.StartWithSchema(t, source))
}

// startPostureFreshActivation starts an empty database and applies the schema
// to it, so posture_notification_activation.activated_at is the instant of this
// test. A clone carries the instant its template was built, which is older.
func startPostureFreshActivation(t *testing.T) postureHarness {
	t.Helper()
	h := testdb.StartEmpty(t)
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(context.Background(), h.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	return newPostureHarness(t, h)
}

func newPostureHarness(t *testing.T, h *testdb.Harness) postureHarness {
	t.Helper()
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), limits)
	if err != nil {
		t.Fatal(err)
	}
	p := postureHarness{t: t, h: h, service: service}
	p.owner = p.session("owner")
	p.reader = p.session("operator")
	return p
}

// session seeds a live general session signed in through the provider.
func (p postureHarness) session(role string) auth.Session {
	p.t.Helper()
	session := p.unsignedSession(role)
	testdb.SignIn(context.Background(), p.t, p.h.ApplicationPool(), session.ID)
	return session
}

// scopedOperator seeds an active Operator whose role assignment is limited to
// one named static device group.
func (p postureHarness) scopedOperator() auth.Session {
	p.t.Helper()
	ctx := context.Background()
	session := p.session("operator")
	pool := p.h.ApplicationPool()
	groupID := uuid.New()
	tx, err := pool.Begin(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	name := "Scoped " + groupID.String()[:8]
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, groupID, name, p.owner.UserID); err != nil {
		p.t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, groupID, name, make([]byte, 32), p.owner.UserID); err != nil {
		p.t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, session.UserID, p.owner.UserID); err != nil {
		p.t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, session.UserID, groupID); err != nil {
		p.t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		p.t.Fatal(err)
	}
	return session
}

// unsignedSession seeds a live session row that no provider sign-in proved, so
// it carries no authority.
func (p postureHarness) unsignedSession(role string) auth.Session {
	p.t.Helper()
	ctx := context.Background()
	user, session := uuid.New(), uuid.New()
	pool := p.h.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role); err != nil {
		p.t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',sha256($3),sha256($4),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, session, user, []byte(session.String()), []byte(user.String())); err != nil {
		p.t.Fatal(err)
	}
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

// homebrewRules are the rules on by default that rest on the Mac's correlated
// agent. A fixture Mac has no agent, so a test about other rules sets them
// aside. homebrew-current ships switched off, so it needs none of that.
var homebrewRules = []string{"agent-reporting", "homebrew-policy-conformance", "critical-vulnerabilities"}

type deviceSeed struct {
	// platform is empty for a device the platform discriminator has not classified.
	platform, family string
	// enrolmentType defaults to device; user-enrollment-device is a User Enrollment.
	enrolmentType string
	lastSeen      time.Duration
	factAge       time.Duration
	facts         map[string]string
}

// device seeds one enabled device-channel enrolment with SecurityInfo facts
// observed factAge ago and a check-in lastSeen ago. Mac facts carry current
// acknowledgements by default; iOS tests opt in to exercise their controls.
func (p postureHarness) device(seed deviceSeed) uuid.UUID {
	p.t.Helper()
	ctx := context.Background()
	pool := p.h.ApplicationPool()
	enrolment, command := uuid.New(), uuid.New()
	channel := "posture-" + enrolment.String()
	var platform, family *string
	operatingSystem := "macOS"
	if seed.platform != "" {
		platform, family = &seed.platform, &seed.family
	}
	if seed.platform == "ios" {
		operatingSystem = "iOS"
	}
	enrolmentType := "device"
	if seed.enrolmentType != "" {
		enrolmentType = seed.enrolmentType
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,$4,'27.0',$2,$3,gen_random_uuid())`, channel, platform, family, operatingSystem); err != nil {
		p.t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,topic,push_magic,token_hex,token_update_tally,last_seen_at) VALUES ($1,$2,$2,$4,true,false,'topic','magic','aa',1,clock_timestamp()-make_interval(secs => $3))`,
		enrolment, channel, seed.lastSeen.Seconds(), enrolmentType); err != nil {
		p.t.Fatal(err)
	}
	if len(seed.facts) > 0 {
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, command, command.String(), []byte("payload")); err != nil {
			p.t.Fatal(err)
		}
	}
	for path, value := range seed.facts {
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES ($1,$2,'SecurityInfo',$3,$4::jsonb,clock_timestamp()-make_interval(secs => $5))`, enrolment, command, path, value, seed.factAge.Seconds()); err != nil {
			p.t.Fatal(err)
		}
	}
	if seed.platform == "macos" && len(seed.facts) > 0 {
		p.acknowledge(enrolment)
	}
	return enrolment
}

// passcode stores the projected declarative status document an iPhone's
// passcode items produce: each non-nil value was reported age ago, in a report
// the current authentication generation owns.
func (p postureHarness) passcode(enrolment uuid.UUID, age time.Duration, present, compliant *bool) {
	p.t.Helper()
	ctx := context.Background()
	pool := p.h.MigrationPool()
	report := uuid.New()
	at := time.Now().UTC().Add(-age)
	var items []statusfacts.ItemValue
	for name, value := range map[string]*bool{"passcode.is-present": present, "passcode.is-compliant": compliant} {
		if value != nil {
			items = append(items, statusfacts.ItemValue{Name: name, Value: json.RawMessage(map[bool]string{true: "true", false: "false"}[*value])})
		}
	}
	document, err := statusfacts.Apply(statusfacts.Unreported(), items, false, report, at, []string{"passcode.is-present", "passcode.is-compliant"})
	if err != nil {
		p.t.Fatal(err)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		p.t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,sha256($3),(SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2))`, report, enrolment, []byte(report.String())); err != nil {
		p.t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at,authentication_generation) SELECT $1,$2,$3,$4,clock_timestamp(),authentication_generation FROM mdm_declaration_status_reports WHERE id=$4`, enrolment, statusfacts.CurrentSchemaVersion, raw, report); err != nil {
		p.t.Fatal(err)
	}
}

func flag(value bool) *bool { return &value }

func goodMacFacts(fileVault string) map[string]string {
	return map[string]string{
		"SecurityInfo/SecurityInfo/SystemIntegrityProtectionEnabled": "true",
		"SecurityInfo/SecurityInfo/FDE_Enabled":                      fileVault,
		"SecurityInfo/SecurityInfo/FirewallSettings":                 `{"schemaVersion":1,"state":"reported","settings":{"FirewallEnabled":true}}`,
	}
}

func fleetDevice(t *testing.T, view FleetView, enrolment uuid.UUID) Device {
	t.Helper()
	for _, device := range view.Devices {
		if device.EnrolmentID == enrolment.String() {
			return device
		}
	}
	t.Fatalf("device %s is not in the fleet view", enrolment)
	return Device{}
}

func TestPostureFleetVerdictsFollowFreshnessOfflineAndExceptions(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	healthy := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	unencrypted := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	stale := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: 30 * time.Hour, facts: goodMacFacts("true")})
	offline := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: 8 * 24 * time.Hour, factAge: time.Hour, facts: goodMacFacts("true")})
	silent := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour})
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Hour})
	p.passcode(phone, time.Hour, flag(true), flag(true))
	weakPhone := p.device(deviceSeed{platform: "ios", family: "iPad", lastSeen: time.Hour})
	p.passcode(weakPhone, time.Hour, flag(true), flag(false))
	quietPhone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Hour})
	unclassified := p.device(deviceSeed{lastSeen: time.Hour})

	// Unsupported controls do not decide the verdict. A required reference
	// or fact that is missing still cannot pass.
	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if !view.Complete || len(view.Devices) != 8 || len(view.Policies) != 2 || view.Policies[0].ID != "macos" || view.Policies[1].ID != "ios" {
		t.Fatalf("fleet view = complete %v, %d devices, policies %+v", view.Complete, len(view.Devices), view.Policies)
	}
	for _, device := range view.Devices {
		if device.EnrolmentID == unclassified.String() {
			t.Fatal("a device with no platform was evaluated")
		}
		wantPolicy := map[string]string{"macos": "macos", "ios": "ios"}[device.Platform]
		if device.Verdict.PolicyID != wantPolicy || wantPolicy == "" {
			t.Fatalf("%s platform %s evaluated against policy %q", device.EnrolmentID, device.Platform, device.Verdict.PolicyID)
		}
	}
	for enrolment, want := range map[uuid.UUID]State{healthy: StateUnknown, unencrypted: StateNonCompliant, stale: StateStale, offline: StateNonCompliant, silent: StateUnknown, phone: StateUnknown, weakPhone: StateNonCompliant, quietPhone: StateUnknown} {
		if got := fleetDevice(t, view, enrolment).Verdict; got.State != want {
			t.Errorf("%s verdict = %s/%s, want %s", enrolment, got.State, got.Reason, want)
		}
	}
	if fleetDevice(t, view, offline).Verdict.Reason != ReasonDeviceOffline {
		t.Fatal("the offline device was not non-compliant for being offline")
	}
	if fleetDevice(t, view, healthy).Verdict.Reason != ReasonReferenceMissing {
		t.Fatalf("healthy device reason = %s", fleetDevice(t, view, healthy).Verdict.Reason)
	}
	if got := fleetDevice(t, view, phone).Verdict; got.State != StateUnknown || got.Reason != ReasonReferenceMissing {
		t.Fatalf("a compliant passcode phone must stay unknown until its OS currency is proven: %s/%s", got.State, got.Reason)
	}
	if got := fleetDevice(t, view, weakPhone).Verdict; got.Reason != ReasonValueMismatch {
		t.Fatalf("weak passcode reason = %s", got.Reason)
	}
	if got := fleetDevice(t, view, quietPhone).Verdict; got.Reason != ReasonFactMissing {
		t.Fatalf("a phone with no passcode report reason = %s", got.Reason)
	}
	for _, rule := range fleetDevice(t, view, phone).Verdict.Rules {
		if rule.RuleID == "passcode-required" && (rule.State != RuleCompliant || len(rule.Evidence) != 1 || rule.Evidence[0].Source != SourceDDMStatus || rule.Evidence[0].Observed == nil || !*rule.Evidence[0].Observed) {
			t.Fatalf("passcode evidence = %+v", rule)
		}
	}
	if *view.Counts != (Counts{NonCompliant: 3, Stale: 1, Unknown: 4}) {
		t.Fatalf("counts = %+v", view.Counts)
	}

	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	// The Mac's OS currency has no reference yet (no catalogue, no delay),
	// and there is no agent. Explicitly set those supported rules aside.
	for _, rule := range append([]string{"os-current"}, homebrewRules...) {
		if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: healthy.String(), RuleID: rule, ExpiresAt: expires}); err != nil {
			t.Fatalf("grant %s: %v", rule, err)
		}
	}
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	device := fleetDevice(t, view, healthy)
	if device.Verdict.State != StateCompliant || device.Verdict.Reason != ReasonExcepted {
		t.Fatalf("fully excepted healthy device = %s/%s", device.Verdict.State, device.Verdict.Reason)
	}
	// The iOS rule with no proven value is set aside the same way, under the iOS
	// policy; the excepted phone is compliant only with the excepted reason.
	for _, rule := range []string{"os-current"} {
		if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: phone.String(), RuleID: rule, ExpiresAt: expires}); err != nil {
			t.Fatalf("grant %s: %v", rule, err)
		}
	}
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := fleetDevice(t, view, phone).Verdict; got.State != StateCompliant || got.Reason != ReasonExcepted {
		t.Fatalf("excepted phone = %s/%s", got.State, got.Reason)
	}
	if got := fleetDevice(t, view, quietPhone).Verdict; got.State != StateUnknown {
		t.Fatalf("an exception on another phone changed this one: %s", got.State)
	}
	for _, rule := range device.Verdict.Rules {
		if rule.RuleID == "storage-encryption" && (rule.State != RuleCompliant || len(rule.Evidence) != 1 || rule.Evidence[0].Source != SourceSecurityInfo || rule.Evidence[0].AgeSeconds < 3500) {
			t.Fatalf("FileVault evidence = %+v", rule)
		}
		if rule.RuleID == "os-current" && (rule.State != RuleExcepted || rule.Exception == nil || !rule.Exception.ExpiresAt.Equal(expires)) {
			t.Fatalf("excepted rule = %+v", rule)
		}
	}
}

func TestPostureExceptionsAreOwnerOnlyBoundedAuditedAndOneWay(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	enrolment := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Hour})
	unclassified := p.device(deviceSeed{lastSeen: time.Hour})
	now := time.Now().UTC().Truncate(time.Second)
	grant := GrantRequest{EnrolmentID: enrolment.String(), RuleID: "storage-encryption", ExpiresAt: now.Add(30 * 24 * time.Hour)}

	if _, err := p.service.Grant(ctx, p.reader, grant); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an Operator grant = %v, want forbidden", err)
	}
	admin := p.session("admin")
	if _, err := p.service.Grant(ctx, p.unsignedSession("admin"), grant); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an unsigned Admin grant = %v, want forbidden", err)
	}
	for name, request := range map[string]GrantRequest{
		"unknown rule":      {EnrolmentID: enrolment.String(), RuleID: "kernel-extensions", ExpiresAt: grant.ExpiresAt},
		"past expiry":       {EnrolmentID: enrolment.String(), RuleID: "storage-encryption", ExpiresAt: now.Add(-time.Minute)},
		"beyond maximum":    {EnrolmentID: enrolment.String(), RuleID: "storage-encryption", ExpiresAt: now.Add(p.service.limits.ExceptionMaximum + time.Hour)},
		"fractional expiry": {EnrolmentID: enrolment.String(), RuleID: "storage-encryption", ExpiresAt: grant.ExpiresAt.Add(time.Millisecond)},
		"bad device":        {EnrolmentID: "not-a-device", RuleID: "storage-encryption", ExpiresAt: grant.ExpiresAt},
	} {
		if _, err := p.service.Grant(ctx, p.owner, request); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s grant = %v, want invalid", name, err)
		}
	}
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: unclassified.String(), RuleID: "storage-encryption", ExpiresAt: grant.ExpiresAt}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a grant on a device with no policy = %v, want not found", err)
	}
	// Each platform's exceptions name only its own policy's rules.
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: phone.String(), RuleID: "storage-encryption", ExpiresAt: grant.ExpiresAt}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a macOS rule on an iPhone = %v, want invalid", err)
	}
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: enrolment.String(), RuleID: "passcode-required", ExpiresAt: grant.ExpiresAt}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("an iOS rule on a Mac = %v, want invalid", err)
	}
	phoneGrant, err := p.service.Grant(ctx, admin, GrantRequest{EnrolmentID: phone.String(), RuleID: "os-current", ExpiresAt: grant.ExpiresAt})
	if err != nil || phoneGrant.PolicyID != "ios" || phoneGrant.GrantedBy != admin.UserID {
		t.Fatalf("an iOS grant = %+v, %v", phoneGrant, err)
	}
	phoneView, err := p.service.Device(ctx, p.reader, phone.String())
	if err != nil || phoneView.Policy.ID != "ios" || len(phoneView.Exceptions) != 1 || phoneView.Device.Platform != "ios" {
		t.Fatalf("iPhone device view = %+v, %v", phoneView, err)
	}
	for _, rule := range phoneView.Device.Verdict.Rules {
		if rule.RuleID == "os-current" && (rule.State != RuleExcepted || rule.Exception == nil) {
			t.Fatalf("excepted iOS rule = %+v", rule)
		}
	}
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: uuid.NewString(), RuleID: "storage-encryption", ExpiresAt: grant.ExpiresAt}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a grant on an unknown device = %v, want not found", err)
	}

	record, err := p.service.Grant(ctx, p.owner, grant)
	if err != nil {
		t.Fatal(err)
	}
	if record.State != "active" || record.RuleID != "storage-encryption" || record.PolicyID != "macos" || record.GrantedBy != p.owner.UserID || !record.ExpiresAt.Equal(grant.ExpiresAt) {
		t.Fatalf("granted = %+v", record)
	}
	if _, err := p.service.Grant(ctx, p.owner, grant); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second live exception for one rule = %v, want conflict", err)
	}
	var stored int
	if err := p.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'posture.exception.granted' AND actor_user_id = $1 AND subject_id = $2
 AND data = jsonb_build_object('schemaVersion', 1, 'exceptionId', $3::text, 'policyId', 'macos', 'ruleId', 'storage-encryption', 'expiresAt', $4::text)`,
		p.owner.UserID, enrolment, record.ID, grant.ExpiresAt.Format("2006-01-02T15:04:05Z")).Scan(&stored); err != nil || stored != 1 {
		t.Fatalf("grant audit rows = %d, %v", stored, err)
	}

	view, err := p.service.Device(ctx, p.reader, enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Exceptions) != 1 || view.Exceptions[0].State != "active" || view.Policy.ID != "macos" {
		t.Fatalf("device exceptions = %+v", view.Exceptions)
	}
	for _, rule := range view.Device.Verdict.Rules {
		// The exception sets the rule aside; the observed state stays visible.
		if rule.RuleID == "storage-encryption" && (rule.State != RuleExcepted || len(rule.Evidence) != 1 || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed) {
			t.Fatalf("excepted FileVault rule = %+v", rule)
		}
	}

	if _, err := p.service.Revoke(ctx, p.reader, enrolment.String(), record.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a non-Owner revoke = %v, want forbidden", err)
	}
	if _, err := p.service.Revoke(ctx, p.owner, phone.String(), record.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a revoke through another device = %v, want not found", err)
	}
	revoked, err := p.service.Revoke(ctx, p.owner, enrolment.String(), record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.State != "revoked" || revoked.RevokedBy == nil || *revoked.RevokedBy != p.owner.UserID || revoked.RevokedAt == nil {
		t.Fatalf("revoked = %+v", revoked)
	}
	if _, err := p.service.Revoke(ctx, p.owner, enrolment.String(), record.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second revoke = %v, want conflict", err)
	}
	if err := p.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'posture.exception.revoked' AND actor_user_id = $1 AND subject_id = $2
 AND data = jsonb_build_object('schemaVersion', 1, 'exceptionId', $3::text, 'policyId', 'macos', 'ruleId', 'storage-encryption')`, p.owner.UserID, enrolment, record.ID).Scan(&stored); err != nil || stored != 1 {
		t.Fatalf("revoke audit rows = %d, %v", stored, err)
	}
	// Revocation is one-way even for a direct write by the application role.
	if _, err := p.h.ApplicationPool().Exec(ctx, `UPDATE posture_exceptions SET revoked_at = NULL, revoked_by = NULL WHERE id = $1`, record.ID); err == nil {
		t.Fatal("a revoked exception was restored")
	}
	if _, err := p.h.ApplicationPool().Exec(ctx, `UPDATE posture_exceptions SET expires_at = expires_at + interval '1 day' WHERE id = $1`, record.ID); err == nil {
		t.Fatal("the application role changed an exception's expiry")
	}
	view, err = p.service.Device(ctx, p.reader, enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if view.Device.Verdict.State != StateNonCompliant || len(view.Exceptions) != 1 || view.Exceptions[0].State != "revoked" {
		t.Fatalf("after revoke: %s, %+v", view.Device.Verdict.State, view.Exceptions)
	}
	// A new exception may follow a revoked one.
	if _, err := p.service.Grant(ctx, p.owner, grant); err != nil {
		t.Fatalf("a grant after revocation: %v", err)
	}
	if _, err := p.service.Device(ctx, p.reader, unclassified.String()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a device read with no policy = %v, want not found", err)
	}
}

// A User Enrollment device (a device-channel enrolment of type
// user-enrollment-device) is evaluated like any iPhone: Apple's schema allows
// the passcode status items and the OS version query for it, so none of its
// rules is not applicable, and a missing fact still cannot pass.
func TestPostureUserEnrollmentIPhoneIsEvaluatedAndNoRuleIsSilentlySkipped(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", enrolmentType: "user-enrollment-device", lastSeen: time.Hour})
	p.passcode(phone, time.Hour, flag(true), flag(true))
	view, err := p.service.Device(ctx, p.reader, phone.String())
	if err != nil {
		t.Fatal(err)
	}
	if view.Policy.ID != "ios" || view.Device.Verdict.State != StateUnknown || len(view.Device.Verdict.Rules) != len(IOSPolicy.Rules) {
		t.Fatalf("User Enrollment iPhone = %s/%s with %d rules", view.Device.Verdict.State, view.Device.Verdict.Reason, len(view.Device.Verdict.Rules))
	}
	for _, rule := range view.Device.Verdict.Rules {
		if rule.State == RuleNotApplicable {
			t.Fatalf("rule %s is not applicable although Apple allows its report for User Enrollment", rule.RuleID)
		}
	}
	rules := map[string]RuleState{}
	for _, rule := range view.Device.Verdict.Rules {
		rules[rule.RuleID] = rule.State
	}
	if rules["passcode-required"] != RuleCompliant || rules["passcode-compliance"] != RuleCompliant || rules["os-current"] != RuleUnknown {
		t.Fatalf("rule states = %v", rules)
	}
}

// An exception sets a required rule aside; a rule that does not apply to the
// device has nothing to set aside, so a grant on it is a conflict, and the
// same rule on a device it does apply to is granted. No real iOS rule is
// not-applicable under today's schema, so the first collected rule is
// temporarily gated on a key Apple forbids for User Enrollment.
func TestPostureGrantRefusesARuleThatIsNotApplicableToTheDevice(t *testing.T) {
	original := IOSPolicy.Rules[0].Gate
	IOSPolicy.Rules[0].Gate = &Gate{Family: mdmschema.FamilyCommand, Name: "DeviceInformation", Path: "Queries.QueriesItem.SerialNumber"}
	t.Cleanup(func() { IOSPolicy.Rules[0].Gate = original })
	p := startPosture(t)
	ctx := context.Background()
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	rule := IOSPolicy.Rules[0].ID
	enrolled := p.device(deviceSeed{platform: "ios", family: "iPhone", enrolmentType: "user-enrollment-device", lastSeen: time.Hour})
	ordinary := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Hour})

	view, err := p.service.Device(ctx, p.reader, enrolled.String())
	if err != nil {
		t.Fatal(err)
	}
	if got := view.Device.Verdict.Rules[0]; got.RuleID != rule || got.State != RuleNotApplicable || got.Reason != ReasonNotApplicable {
		t.Fatalf("User Enrollment rule = %+v", got)
	}
	_, err = p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: enrolled.String(), RuleID: rule, ExpiresAt: expires})
	if !errors.Is(err, ErrRuleNotApplicable) || !errors.Is(err, ErrConflict) {
		t.Fatalf("a grant on a not-applicable rule = %v, want the not-applicable conflict", err)
	}
	var stored int
	if err := p.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM posture_exceptions WHERE enrolment_id = $1`, enrolled).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("a refused grant left %d rows, %v", stored, err)
	}
	if err := p.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'posture.exception.granted' AND subject_id = $1`, enrolled).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("a refused grant left %d audit rows, %v", stored, err)
	}
	// An applicable rule on the same device is still excepted normally.
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: enrolled.String(), RuleID: "os-current", ExpiresAt: expires}); err != nil {
		t.Fatalf("a grant on an applicable rule of the same device: %v", err)
	}
	if _, err := p.service.Grant(ctx, p.owner, GrantRequest{EnrolmentID: ordinary.String(), RuleID: rule, ExpiresAt: expires}); err != nil {
		t.Fatalf("a grant on a device the rule applies to: %v", err)
	}
}

// Pages, the counts and the whole-fleet visit agree whether or not the fleet
// ends on a chunk boundary.
func TestPostureFleetPagesListEachDeviceOnce(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	p.service.limits.FleetDevices = 2
	want := []string{}
	for seeded := range 5 {
		if seeded >= 3 { // Three, four and five devices.
			var visited []string
			if _, err := p.service.VisitFleet(ctx, p.reader, func(device Device) error {
				visited = append(visited, device.EnrolmentID)
				return nil
			}); err != nil {
				t.Fatalf("the visit across %d devices failed: %v", seeded, err)
			}
			slices.Sort(want)
			if !slices.Equal(visited, want) {
				t.Fatalf("the visit lists %v, want %v", visited, want)
			}
			for limit, size := range map[uint64]int{0: 2, 1: 1, 2: 2} {
				listed, query := []string{}, FleetQuery{Limit: limit}
				for {
					view, err := p.service.FleetPage(ctx, p.reader, query)
					if err != nil {
						t.Fatal(err)
					}
					if (view.Counts != nil) != (query.Cursor == "") || (view.Counts != nil && *view.Counts != (Counts{Unknown: seeded})) {
						t.Fatalf("counts after %q = %+v, want %d unknown on the first page only", query.Cursor, view.Counts, seeded)
					}
					if view.Complete != (view.NextCursor == nil) || (!view.Complete && len(view.Devices) != size) {
						t.Fatalf("limit %d: complete %v with %d devices", limit, view.Complete, len(view.Devices))
					}
					for _, device := range view.Devices {
						listed = append(listed, device.EnrolmentID)
					}
					if view.NextCursor == nil {
						break
					}
					query.Cursor = *view.NextCursor
				}
				slices.Sort(want)
				if !slices.Equal(listed, want) {
					t.Fatalf("limit %d lists %v, want %v", limit, listed, want)
				}
			}
		}
		want = append(want, p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("true")}).String())
	}
	slices.Sort(want)
	selected := want[:2]
	view, err := p.service.FleetPage(ctx, p.reader, FleetQuery{Selection: &FleetSelection{Enrolments: []uuid.UUID{uuid.MustParse(selected[0]), uuid.MustParse(selected[1])}}})
	if err != nil {
		t.Fatal(err)
	}
	var gotSelected []string
	for _, device := range view.Devices {
		gotSelected = append(gotSelected, device.EnrolmentID)
	}
	if !slices.Equal(gotSelected, selected) || view.Counts == nil || *view.Counts != (Counts{Unknown: len(selected)}) || !view.Complete {
		t.Fatalf("selected fleet page = %v (%+v, complete %v), want %v", gotSelected, view.Counts, view.Complete, selected)
	}
	scoped := p.scopedOperator()
	var assignmentID, groupID uuid.UUID
	if err := p.h.ApplicationPool().QueryRow(ctx, `SELECT a.id, g.group_id FROM access_assignments a JOIN access_assignment_groups g ON g.assignment_id = a.id WHERE a.user_id = $1`, scoped.UserID).Scan(&assignmentID, &groupID); err != nil {
		t.Fatal(err)
	}
	visible := want[:4]
	for _, id := range visible {
		p.exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, groupID, uuid.MustParse(id))
	}
	scope := &accessScope{userID: uuid.MustParse(scoped.UserID), qualified: []uuid.UUID{assignmentID}}
	stopErr := errors.New("stop visit")
	checkVisits := func(name string, expected []string, run func(context.Context, pgx.Tx, time.Time, switchSet, Limits, func(Device) error) error) {
		t.Helper()
		var got, stopped []string
		var gotErr, gotStopErr error
		if err := p.service.read(ctx, p.reader, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			switches, err := readSwitches(ctx, tx)
			if err != nil {
				return err
			}
			limits, err := readLimits(ctx, tx)
			if err != nil {
				return err
			}
			gotErr = run(ctx, tx, now, switches, limits, func(device Device) error {
				got = append(got, device.EnrolmentID)
				return nil
			})
			if gotErr != nil {
				return nil
			}
			gotStopErr = run(ctx, tx, now, switches, limits, func(device Device) error {
				stopped = append(stopped, device.EnrolmentID)
				if len(stopped) == 3 {
					return stopErr
				}
				return nil
			})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if gotErr != nil || !slices.Equal(got, expected) {
			t.Fatalf("%s visited %v (%v), want %v", name, got, gotErr, expected)
		}
		if !errors.Is(gotStopErr, stopErr) || gotStopErr.Error() != stopErr.Error() || !slices.Equal(stopped, expected[:3]) {
			t.Fatalf("%s stop visited %v (%v), want %v and %v", name, stopped, gotStopErr, expected[:3], stopErr)
		}
	}
	checkVisits("matching", want, func(ctx context.Context, tx pgx.Tx, now time.Time, switches switchSet, limits Limits, visit func(Device) error) error {
		return p.service.visitMatchingEnrolments(ctx, tx, now, switches, limits, nil, visit)
	})
	checkVisits("scoped", visible, func(ctx context.Context, tx pgx.Tx, now time.Time, switches switchSet, limits Limits, visit func(Device) error) error {
		return p.service.visitEnrolmentsForScope(ctx, tx, now, switches, limits, scope, visit)
	})
	for _, query := range []FleetQuery{{Limit: 3}, {Cursor: "NOT-A-UUID"}} {
		if _, err := p.service.FleetPage(ctx, p.reader, query); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%+v: %v", query, err)
		}
	}
}
