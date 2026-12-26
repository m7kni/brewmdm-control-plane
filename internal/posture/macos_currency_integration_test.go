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

// macHardware stores the projected declarative status document a Mac's
// softwareupdate.device-id item produces, reported an hour ago in a report the
// current authentication generation owns.
func (p postureHarness) macHardware(enrolment uuid.UUID, deviceID string) {
	p.t.Helper()
	value, err := json.Marshal(deviceID)
	if err != nil {
		p.t.Fatal(err)
	}
	p.macStatusItem(enrolment, statusfacts.ItemValue{Name: "softwareupdate.device-id", Value: value})
}

func (p postureHarness) macStatusItem(enrolment uuid.UUID, item statusfacts.ItemValue) {
	p.t.Helper()
	ctx := context.Background()
	pool := p.h.MigrationPool()
	report := uuid.New()
	document, err := statusfacts.Apply(statusfacts.Unreported(), []statusfacts.ItemValue{item}, false, report, time.Now().UTC().Add(-time.Hour), []string{item.Name})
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
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at,authentication_generation) SELECT $1,$2,$3,$4,clock_timestamp(),authentication_generation FROM mdm_declaration_status_reports WHERE id=$4
 ON CONFLICT (enrolment_id) DO UPDATE SET device_facts=EXCLUDED.device_facts,last_applied_report_id=EXCLUDED.last_applied_report_id,updated_at=EXCLUDED.updated_at,authentication_generation=EXCLUDED.authentication_generation`, enrolment, statusfacts.CurrentSchemaVersion, raw, report); err != nil {
		p.t.Fatal(err)
	}
}

// currentMacOS gives each Mac the whole OS currency reference, so its
// os-current rule passes: the recorded catalogue, a zero macOS delay, the
// J274AP hardware identifier and a bound 27.0.1 OS witness. Tests about other
// rules use it to keep a Mac's verdict resting on the rules they exercise.
func (p postureHarness) currentMacOS(enrolments ...uuid.UUID) {
	p.t.Helper()
	p.seedIOSCatalogue()
	if _, err := p.service.SetMacOSUpdateDelay(context.Background(), p.owner, 0); err != nil && !errors.Is(err, ErrConflict) {
		p.t.Fatal(err)
	}
	for _, enrolment := range enrolments {
		p.osWitness(enrolment, "Mac14,2", "27.0.1")
		p.macHardware(enrolment, "J274AP")
	}
}

func (p postureHarness) osCurrent(enrolment uuid.UUID) RuleResult {
	p.t.Helper()
	view, err := p.service.Device(context.Background(), p.reader, enrolment.String())
	if err != nil {
		p.t.Fatal(err)
	}
	if view.Policy.ID != "macos" && view.Policy.ID != "ios" {
		p.t.Fatalf("policy = %s", view.Policy.ID)
	}
	return ruleOf(p.t, view.Device, "os-current")
}

func TestPostureOSCurrencyRejectsACatalogueFromAfterTheEvaluation(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, facts: goodMacFacts("true")})
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	p.osWitness(mac, "Mac14,2", "27.0.1")
	p.macHardware(mac, "J274AP")
	p.osWitness(phone, "iPhone15,2", "26.7.1")
	if _, err := p.service.SetMacOSUpdateDelay(t.Context(), p.owner, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := p.service.SetIOSUpdateDelay(t.Context(), p.owner, 0); err != nil {
		t.Fatal(err)
	}
	// A clock correction can put the last successful poll in the future.
	p.seedIOSCatalogueWith(-time.Hour, 0)
	for platform, id := range map[string]uuid.UUID{"macos": mac, "ios": phone} {
		if rule := p.osCurrent(id); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
			t.Errorf("%s with a future snapshot = %s/%s", platform, rule.State, rule.Reason)
		}
	}
	p.seedIOSCatalogue()
	if rule := p.osCurrent(mac); rule.State != RuleCompliant {
		t.Errorf("Mac with a current snapshot = %+v", rule)
	}
	if rule := p.osCurrent(phone); rule.State != RuleNonCompliant {
		t.Errorf("phone with a current snapshot = %+v", rule)
	}
}

// A Mac is held to the newest macOS release the recorded catalogue offers for
// its software-update device identifier, less the Owner's macOS delay. The iOS
// delay is not the Mac's delay, and nothing missing is ever read as current.
func TestPostureMacOSCurrencyUsesTheCatalogueTheHardwareAndTheMacOSDelay(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	current := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, facts: goodMacFacts("true")})
	behind := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, facts: goodMacFacts("true")})
	noHardware := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, facts: goodMacFacts("true")})
	unwitnessed := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, facts: goodMacFacts("true")})
	p.osWitness(current, "Mac14,2", "27.0.1")
	p.osWitness(behind, "Mac14,2", "26.7.1")
	p.osWitness(noHardware, "Mac14,2", "27.0.1")
	for _, enrolment := range []uuid.UUID{current, behind, unwitnessed} {
		p.macHardware(enrolment, "J274AP")
	}

	// No catalogue and no delay: the reference is missing, never invented.
	for _, enrolment := range []uuid.UUID{current, behind} {
		if rule := p.osCurrent(enrolment); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
			t.Fatalf("no reference = %+v", rule)
		}
	}
	// A catalogue, and an iOS delay, but no macOS delay is still no reference.
	p.seedIOSCatalogue()
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 10); err != nil {
		t.Fatal(err)
	}
	if rule := p.osCurrent(behind); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("catalogue and an iOS delay without a macOS delay = %+v", rule)
	}
	// A ten-day delay reaches back to 20 September 2026: the newest release
	// posted by then for J274AP is 27.0.
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.owner, 10); err != nil {
		t.Fatal(err)
	}
	if rule := p.osCurrent(current); rule.State != RuleCompliant || len(rule.Evidence) != 1 || rule.Evidence[0].Source != SourceOSObservation {
		t.Fatalf("27.0.1 against 27.0 = %+v", rule)
	}
	if rule := p.osCurrent(behind); rule.State != RuleNonCompliant || rule.Reason != ReasonValueMismatch {
		t.Fatalf("26.7.1 against 27.0 = %+v", rule)
	}
	// No reported hardware identifier leaves no floor; no bound OS witness is
	// a missing fact.
	if rule := p.osCurrent(noHardware); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("no hardware identifier = %+v", rule)
	}
	if rule := p.osCurrent(unwitnessed); rule.State != RuleUnknown || rule.Reason != ReasonFactMissing {
		t.Fatalf("no bound OS witness = %+v", rule)
	}
	// A longer macOS delay lowers the floor below 26.7.1, and the iOS delay
	// moving changes nothing for a Mac.
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.owner, 40); err != nil {
		t.Fatal(err)
	}
	if rule := p.osCurrent(behind); rule.State != RuleCompliant {
		t.Fatalf("26.7.1 with a longer delay = %+v", rule)
	}
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 0); err != nil {
		t.Fatal(err)
	}
	if rule := p.osCurrent(behind); rule.State != RuleCompliant {
		t.Fatalf("the iOS delay moved the Mac floor = %+v", rule)
	}
	// Hardware no catalogue release supports has no floor.
	p.macHardware(behind, "J999AP")
	if rule := p.osCurrent(behind); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("unsupported hardware = %+v", rule)
	}
	// The fleet read evaluates the same rule for Macs and shows the setting.
	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if rule := ruleOf(t, fleetDevice(t, view, current), "os-current"); rule.State != RuleCompliant {
		t.Fatalf("fleet Mac os-current = %+v", rule)
	}
	if got := view.MacOSUpdateDelay; got.DelayDays == nil || *got.DelayDays != 40 || got.ChangedBy == nil || *got.ChangedBy != p.owner.UserID {
		t.Fatalf("fleet macOS setting = %+v", got)
	}
	if got := view.IOSUpdateDelay; got.DelayDays == nil || *got.DelayDays != 0 {
		t.Fatalf("fleet iOS setting = %+v", got)
	}
	// A failed poll since the snapshot makes the catalogue not current.
	p.exec(`UPDATE mdm_software_update_catalogue_state SET last_attempt_at=last_success_at+interval '1 minute',next_attempt_at=last_success_at+interval '1 minute'+interval '24 hours',last_error_code='transport' WHERE singleton`)
	if rule := p.osCurrent(current); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("catalogue not current = %+v", rule)
	}
}

// A stalled poller's snapshot lacks the newest releases, so past the limits
// bound it is no reference for a Mac either.
func TestPostureMacOSCurrencyRefusesACatalogueOlderThanTheLimitsBound(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, facts: goodMacFacts("true")})
	p.osWitness(mac, "Mac14,2", "26.7.1")
	p.macHardware(mac, "J274AP")
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.owner, 0); err != nil {
		t.Fatal(err)
	}
	maximum := p.service.limits.CatalogueMaxAge
	p.seedIOSCatalogueWith(maximum-time.Hour, 0)
	if rule := p.osCurrent(mac); rule.State != RuleNonCompliant {
		t.Fatalf("a snapshot just inside the bound = %+v", rule)
	}
	p.seedIOSCatalogueWith(maximum+time.Minute, 0)
	if rule := p.osCurrent(mac); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("a snapshot past the bound = %+v", rule)
	}
	// Every release past its expiry leaves no floor at all.
	p.seedIOSCatalogueWith(0, 1)
	if rule := p.osCurrent(mac); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("every release expired = %+v", rule)
	}
}

// A Mac whose declarative status cannot be read has no readable hardware
// identifier: os-current is an evaluation error, never reference-missing and
// never a pass.
func TestPostureMacOSCurrencyWithUnreadableStatusIsAnEvaluationError(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, facts: goodMacFacts("true")})
	p.osWitness(mac, "Mac14,2", "27.0.1")
	p.seedIOSCatalogue()
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.owner, 0); err != nil {
		t.Fatal(err)
	}
	p.unprovenProjection(mac)
	if rule := p.osCurrent(mac); rule.State != RuleEvaluationError {
		t.Fatalf("unreadable status = %+v", rule)
	}
}

func TestPostureMacOSUpdateDelayRequiresFreshFleetOperationsCreateAndIsBoundedAuditedValueFree(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	maximum := int(p.service.limits.MacOSUpdateDelayMaximumDays) // #nosec G115 -- the limits file bounds it below MaxInt32.
	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := view.MacOSUpdateDelay; got.DelayDays != nil || got.ChangedBy != nil || got.ChangedAt != nil || got.MaximumDays != maximum {
		t.Fatalf("initial setting = %+v", got)
	}
	// Issue #93 AC2: update delay requires fresh fleet-wide operations.create.
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.session("auditor"), 7); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor set = %v", err)
	}
	staleOperator := p.session("operator")
	p.exec(`UPDATE sessions SET fresh_at = clock_timestamp() - interval '2 hours' WHERE id = $1`, staleOperator.ID)
	if _, err := p.service.SetMacOSUpdateDelay(ctx, staleOperator, 7); !errors.Is(err, ErrForbidden) {
		t.Fatalf("stale operator set = %v", err)
	}
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.scopedOperator(), 7); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped operator set = %v", err)
	}
	for _, days := range []int{-1, maximum + 1, 1 << 30} {
		if _, err := p.service.SetMacOSUpdateDelay(ctx, p.owner, days); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("delay %d = %v", days, err)
		}
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type = 'posture.macos-update-delay.set'`) + p.count(`SELECT count(*) FROM posture_macos_update_settings WHERE delay_days IS NOT NULL`); n != 0 {
		t.Fatalf("refused sets wrote %d rows", n)
	}
	result, err := p.service.SetMacOSUpdateDelay(ctx, p.reader, 7)
	if err != nil || result.DelayDays == nil || *result.DelayDays != 7 || result.ChangedBy == nil || *result.ChangedBy != p.reader.UserID || result.ChangedAt == nil || result.MaximumDays != maximum {
		t.Fatalf("operator set 7 = %+v, %v", result, err)
	}
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.owner, 7); !errors.Is(err, ErrConflict) {
		t.Fatalf("repeat = %v", err)
	}
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.session("admin"), 0); err != nil {
		t.Fatalf("admin delay 0: %v", err)
	}
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.owner, maximum); err != nil {
		t.Fatalf("owner delay %d: %v", maximum, err)
	}
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type = 'posture.macos-update-delay.set'`); n != 3 {
		t.Fatalf("audited changes = %d, want 3", n)
	}
	// The iOS setting and its audit trail are untouched.
	if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type = 'posture.ios-update-delay.set'`) + p.count(`SELECT count(*) FROM posture_ios_update_settings WHERE delay_days IS NOT NULL`); n != 0 {
		t.Fatalf("the macOS delay wrote %d iOS rows", n)
	}
	var actor, data string
	var subjectSet bool
	if err := p.h.MigrationPool().QueryRow(ctx, `SELECT actor_user_id::text, subject_id IS NOT NULL, data::text FROM audit_events WHERE event_type = 'posture.macos-update-delay.set' AND actor_user_id = $1 LIMIT 1`, p.reader.UserID).Scan(&actor, &subjectSet, &data); err != nil {
		t.Fatal(err)
	}
	if actor != p.reader.UserID || subjectSet || data != `{"schemaVersion": 1}` {
		t.Fatalf("delay audit = actor %s subject %v data %s", actor, subjectSet, data)
	}
}
