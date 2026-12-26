package posture

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func (p postureHarness) count(query string, args ...any) int {
	p.t.Helper()
	var n int
	if err := p.h.MigrationPool().QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		p.t.Fatal(err)
	}
	return n
}

func (p postureHarness) exec(query string, args ...any) {
	p.t.Helper()
	if _, err := p.h.MigrationPool().Exec(context.Background(), query, args...); err != nil {
		p.t.Fatal(err)
	}
}

func ruleOf(t *testing.T, device Device, id string) RuleResult {
	t.Helper()
	return ruleResult(t, device.Verdict, id)
}

func TestPostureRuleSwitchIsAdministrativeAuditedValueFreeAndPolicyWide(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	first := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("true")})
	second := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("true")})
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})

	// Only an administrative session may move a switch.
	const check = "firewall"
	if _, err := p.service.SetRuleSwitch(ctx, p.reader, "macos", check, true); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator switch = %v", err)
	}
	if _, err := p.service.SetRuleSwitch(ctx, p.unsignedSession("admin"), "macos", check, true); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unsigned Admin switch = %v", err)
	}
	for name, ids := range map[string][2]string{"unknown policy": {"windows", "firewall"}, "unknown rule": {"macos", "passcode-required"}, "other platform rule": {"ios", "firewall"}} {
		if _, err := p.service.SetRuleSwitch(ctx, p.owner, ids[0], ids[1], true); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s = %v", name, err)
		}
	}
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", "Password required", true); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("free-text rule = %v", err)
	}
	if n := p.count(`SELECT count(*) FROM posture_rule_switches`) + p.count(`SELECT count(*) FROM audit_events WHERE event_type LIKE 'posture.rule.%'`); n != 0 {
		t.Fatalf("refused switches wrote %d rows", n)
	}
	// Switching an on rule back on is a conflict, never an audited no-op.
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", check, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("switching an on rule on = %v", err)
	}

	admin := p.session("admin")
	result, err := p.service.SetRuleSwitch(ctx, admin, "macos", check, true)
	if err != nil || !result.SwitchedOff || result.PolicyID != "macos" || result.RuleID != check || result.ChangedBy != admin.UserID || result.ChangedAt.IsZero() {
		t.Fatalf("switch off = %+v, %v", result, err)
	}
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", check, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("a repeated switch off = %v", err)
	}
	var actor, data string
	var subjectSet bool
	if err := p.h.MigrationPool().QueryRow(ctx, `SELECT actor_user_id::text, subject_id IS NOT NULL, data::text FROM audit_events WHERE event_type = 'posture.rule.switched-off'`).Scan(&actor, &subjectSet, &data); err != nil {
		t.Fatal(err)
	}
	if actor != admin.UserID || subjectSet || data != `{"ruleId": "firewall", "policyId": "macos", "schemaVersion": 1}` {
		t.Fatalf("switch audit = actor %s subject %v data %s", actor, subjectSet, data)
	}

	// Every macOS device shows the rule switched off; the iOS policy is untouched.
	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, enrolment := range []uuid.UUID{first, second} {
		if rule := ruleOf(t, fleetDevice(t, view, enrolment), check); rule.State != RuleSwitchedOff || rule.Reason != ReasonSwitchedOff {
			t.Fatalf("%s %s = %+v", enrolment, check, rule)
		}
		// OS currency still has no reference, so the switch alone cannot pass.
		if got := fleetDevice(t, view, enrolment).Verdict; got.State != StateUnknown || got.Reason != ReasonReferenceMissing {
			t.Fatalf("%s verdict = %s/%s", enrolment, got.State, got.Reason)
		}
	}
	for _, policy := range view.Policies {
		for _, rule := range policy.Rules {
			if rule.SwitchedOff != (policy.ID == "macos" && (rule.ID == check || rule.ID == "homebrew-current")) {
				t.Fatalf("policy %s rule %+v", policy.ID, rule)
			}
		}
	}
	for _, rule := range fleetDevice(t, view, phone).Verdict.Rules {
		if rule.State == RuleSwitchedOff {
			t.Fatalf("an iOS rule was switched off: %+v", rule)
		}
	}
	deviceView, err := p.service.Device(ctx, p.reader, first.String())
	if err != nil || !slices.ContainsFunc(deviceView.Policy.Rules, func(rule Rule) bool { return rule.ID == check && rule.SwitchedOff }) {
		t.Fatalf("device policy = %+v, %v", deviceView.Policy, err)
	}

	// Give the first Mac a complete OS currency reference. Compliance still
	// rests on the assessed rules.
	p.seedIOSCatalogue()
	if _, err := p.service.SetMacOSUpdateDelay(ctx, p.owner, 0); err != nil {
		t.Fatal(err)
	}
	p.osWitness(first, "Mac14,2", "27.0.1")
	p.macHardware(first, "J274AP")
	// The Homebrew rules rest on an agent this Mac does not have. They are set
	// aside in the fixture, so the audited switches below stay the test's own.
	for _, rule := range homebrewRules {
		p.exec(`INSERT INTO posture_rule_switches(policy_id,rule_id,switched_off,changed_by,changed_at) VALUES('macos',$1,true,$2,clock_timestamp())`, rule, uuid.MustParse(p.owner.UserID))
	}
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := fleetDevice(t, view, first).Verdict; got.State != StateCompliant || got.Reason != ReasonSwitchedOff {
		t.Fatalf("compliant on collected rules = %s/%s, want compliant/switched-off", got.State, got.Reason)
	}

	// Switching back on is audited and restores evaluation of the fact.
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", check, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", check, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("a repeated switch on = %v", err)
	}
	if off, on := p.count(`SELECT count(*) FROM audit_events WHERE event_type = 'posture.rule.switched-off'`), p.count(`SELECT count(*) FROM audit_events WHERE event_type = 'posture.rule.switched-on'`); off != 1 || on != 1 {
		t.Fatalf("switch audit counts off=%d on=%d", off, on)
	}
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if rule := ruleOf(t, fleetDevice(t, view, first), check); rule.State != RuleCompliant || rule.Reason != ReasonSatisfied {
		t.Fatalf("switched back on = %+v", rule)
	}
}

// seedIOSCatalogue records the 30 September 2026 catalogue as the current
// accepted snapshot, as the daily poller would, with every date moved so that
// 30 September 2026 is the database's today: the tests never depend on the
// wall clock.
func (p postureHarness) seedIOSCatalogue() { p.seedIOSCatalogueWith(0, 0) }

// seedIOSCatalogueWith is seedIOSCatalogue for a snapshot fetched age ago;
// expireAfter, when positive, makes every release expire that many days after
// its own posting date. The catalogue still parses (a release expires after it
// is posted), and with a day every release has already expired by today.
func (p postureHarness) seedIOSCatalogueWith(age time.Duration, expireAfter int) {
	p.t.Helper()
	body, err := os.ReadFile("../mdm/softwareupdate/testdata/gdmf-pmv-20260930.json")
	if err != nil {
		p.t.Fatal(err)
	}
	var shift int
	if err := p.h.MigrationPool().QueryRow(context.Background(), `SELECT (date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC')::date - DATE '2026-09-30')`).Scan(&shift); err != nil {
		p.t.Fatal(err)
	}
	var document map[string]map[string][]map[string]any
	if err := json.Unmarshal(body, &document); err != nil {
		p.t.Fatal(err)
	}
	moved := func(value any) string {
		day, err := time.Parse("2006-01-02", value.(string))
		if err != nil {
			p.t.Fatal(err)
		}
		return day.AddDate(0, 0, shift).Format("2006-01-02")
	}
	for _, set := range []string{"PublicAssetSets", "AssetSets", "PublicBackgroundSecurityImprovements"} {
		for _, records := range document[set] {
			for _, record := range records {
				record["PostingDate"] = moved(record["PostingDate"])
				record["ExpirationDate"] = moved(record["ExpirationDate"])
				if expireAfter > 0 {
					posted, err := time.Parse("2006-01-02", record["PostingDate"].(string))
					if err != nil {
						p.t.Fatal(err)
					}
					record["ExpirationDate"] = posted.AddDate(0, 0, expireAfter).Format("2006-01-02")
				}
			}
		}
	}
	if body, err = json.Marshal(document); err != nil {
		p.t.Fatal(err)
	}
	snapshot := uuid.New()
	p.exec(`INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,fetched_at,response_status,content_type,body,body_sha256,parser_version) VALUES ($1,'https://gdmf.apple.com/v2/pmv',clock_timestamp()-$3::interval,200,'application/json',$2,sha256($2),1)`, snapshot, body, age.String())
	p.exec(`UPDATE mdm_software_update_catalogue_state SET current_snapshot_id=$1,last_success_at=snapshot.fetched_at,last_attempt_at=snapshot.fetched_at,next_attempt_at=snapshot.fetched_at+interval '24 hours',last_error_code=NULL
 FROM mdm_software_update_catalogue_snapshots snapshot WHERE snapshot.id=$1 AND singleton`, snapshot)
}

// osWitness gives the device a product type and a bound OS version witness.
func (p postureHarness) osWitness(enrolment uuid.UUID, product, version string) {
	p.t.Helper()
	p.exec(`UPDATE mdm_devices SET model_identifier=$2, os_version=$3 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment, product, version)
	p.exec(`INSERT INTO mdm_device_os_observations(device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id)
 SELECT device.device_channel_id,device.os_version,clock_timestamp()-interval '1 hour',device.authentication_generation,'authenticate',device.authentication_generation
 FROM mdm_devices device JOIN mdm_enrolments enrolment ON enrolment.device_channel_id=device.device_channel_id WHERE enrolment.id=$1
 ON CONFLICT (device_channel_id) DO UPDATE SET os_version=EXCLUDED.os_version, observed_at=EXCLUDED.observed_at`, enrolment)
}

func TestPostureIOSCurrencyUsesTheRecordedCatalogueAndTheUpdateDelay(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	current := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	behind := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	unwitnessed := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	p.osWitness(current, "iPhone15,2", "27.0.1")
	p.osWitness(behind, "iPhone15,2", "26.7.1")
	p.exec(`UPDATE mdm_devices SET model_identifier='iPhone15,2' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, unwitnessed)
	osCurrent := func(enrolment uuid.UUID) RuleResult {
		t.Helper()
		view, err := p.service.Device(ctx, p.reader, enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		return ruleOf(t, view.Device, "os-current")
	}
	// No catalogue and no delay: the reference is missing, never invented.
	for _, enrolment := range []uuid.UUID{current, behind} {
		if rule := osCurrent(enrolment); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
			t.Fatalf("no reference = %+v", rule)
		}
	}
	// A catalogue but no Owner-set delay is still no reference.
	p.seedIOSCatalogue()
	if rule := osCurrent(behind); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("catalogue without a delay = %+v", rule)
	}
	// With a delay that reaches back to 20 September 2026 (ten days before
	// the catalogue's today), the floor is the newest release posted by then
	// for that hardware: 27.0. The Owner sets it through the service.
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 10); err != nil {
		t.Fatal(err)
	}
	if rule := osCurrent(current); rule.State != RuleCompliant || len(rule.Evidence) != 1 || rule.Evidence[0].Source != SourceOSObservation {
		t.Fatalf("27.0.1 against 27.0 = %+v", rule)
	}
	if rule := osCurrent(behind); rule.State != RuleNonCompliant || rule.Reason != ReasonValueMismatch {
		t.Fatalf("26.7.1 against 27.0 = %+v", rule)
	}
	if rule := osCurrent(unwitnessed); rule.State != RuleUnknown || rule.Reason != ReasonFactMissing {
		t.Fatalf("no bound OS witness = %+v", rule)
	}
	// A longer delay lowers the floor below 26.7.1.
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 40); err != nil {
		t.Fatal(err)
	}
	if rule := osCurrent(behind); rule.State != RuleCompliant {
		t.Fatalf("26.7.1 with a longer delay = %+v", rule)
	}
	// Hardware no catalogue release supports has no floor.
	p.exec(`UPDATE mdm_devices SET model_identifier='iPhone99,1' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, behind)
	if rule := osCurrent(behind); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("unsupported hardware = %+v", rule)
	}
	// A failed poll since the snapshot makes the catalogue not current.
	p.exec(`UPDATE mdm_software_update_catalogue_state SET last_attempt_at=last_success_at+interval '1 minute',next_attempt_at=last_success_at+interval '1 minute'+interval '24 hours',last_error_code='transport' WHERE singleton`)
	if rule := osCurrent(current); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("catalogue not current = %+v", rule)
	}
}

func TestPostureSweepNotifiesOncePerTransitionToNonCompliantAndActsOnNothing(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("true")})
	// Non-compliant from its first sweep: a baseline, not a change.
	alreadyFailing := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")})
	// Both Macs run the current release, so a recovery below rests on FileVault
	// and the switched rules, not on a missing OS currency reference.
	p.currentMacOS(mac, alreadyFailing)
	commands := p.count(`SELECT count(*) FROM mdm_commands`)
	fileVault := func(value string) {
		p.exec(`UPDATE mdm_inventory_facts SET value=$2::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac, value)
	}
	alarms := func() int {
		return p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.device.non-compliant'`)
	}
	sweep := func(want int) {
		t.Helper()
		got, err := p.service.Sweep(ctx)
		if err != nil || got != want {
			t.Fatalf("sweep = %d, %v; want %d", got, err, want)
		}
	}
	sweep(0)
	if n := p.count(`SELECT count(*) FROM posture_verdict_states`); n != 2 || alarms() != 0 {
		t.Fatalf("baseline: %d states, %d alarms", n, alarms())
	}
	if state := p.count(`SELECT count(*) FROM posture_verdict_states WHERE enrolment_id=$1 AND state='non-compliant'`, alreadyFailing); state != 1 {
		t.Fatal("the baseline did not record the failing device's verdict")
	}

	// unknown -> non-compliant: exactly one value-free fact, bridged by the outbox.
	fileVault("false")
	sweep(1)
	var subject, data string
	var actorSet bool
	var auditID uuid.UUID
	if err := p.h.MigrationPool().QueryRow(ctx, `SELECT id, subject_id::text, actor_user_id IS NOT NULL OR actor_device_id IS NOT NULL, data::text FROM audit_events WHERE event_type='posture.device.non-compliant'`).Scan(&auditID, &subject, &actorSet, &data); err != nil {
		t.Fatal(err)
	}
	if subject != mac.String() || actorSet || data != `{"policyId": "macos", "schemaVersion": 1}` {
		t.Fatalf("alarm = subject %s actor %v data %s", subject, actorSet, data)
	}
	if n := p.count(`SELECT count(*) FROM outbox_events WHERE topic='audit.event-recorded' AND payload->>'auditEventId'=$1`, auditID.String()); n != 1 {
		t.Fatalf("outbox wakeups for the alarm = %d", n)
	}
	// Still non-compliant: no second notification, however often or however
	// concurrently the sweep runs.
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = p.service.Sweep(ctx)
		}()
	}
	wg.Wait()
	sweep(0)
	if alarms() != 1 {
		t.Fatalf("repeated sweeps raised %d alarms", alarms())
	}
	// A device that keeps failing through a stale read is not notified again.
	age := func(seconds int) {
		p.exec(`UPDATE mdm_inventory_facts SET observed_at=clock_timestamp()-make_interval(secs => $2) WHERE enrolment_id=$1`, mac, seconds)
	}
	age(48 * 3600)
	sweep(0)
	if state := p.count(`SELECT count(*) FROM posture_verdict_states WHERE enrolment_id=$1 AND state='stale' AND decisive_state='non-compliant'`, mac); state != 1 {
		t.Fatal("the stale read was not recorded over the decisive failure")
	}
	age(3600)
	sweep(0)
	if alarms() != 1 {
		t.Fatalf("non-compliant -> stale -> non-compliant raised %d alarms", alarms())
	}
	// Nor through an unknown read: passing FileVault still leaves required
	// Homebrew evidence missing. This is not a recovery.
	fileVault("true")
	sweep(0)
	if state := p.count(`SELECT count(*) FROM posture_verdict_states WHERE enrolment_id=$1 AND state='unknown' AND decisive_state='non-compliant'`, mac); state != 1 {
		t.Fatal("the unknown read was not recorded over the decisive failure")
	}
	fileVault("false")
	sweep(0)
	if alarms() != 1 {
		t.Fatalf("non-compliant -> unknown -> non-compliant raised %d alarms", alarms())
	}
	// Set aside the Homebrew rules that need this fixture's absent agent. A
	// real recovery followed by a new failure must notify again.
	for _, rule := range homebrewRules {
		if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", rule, true); err != nil {
			t.Fatal(err)
		}
	}
	fileVault("true")
	sweep(1) // direct persisted failure -> compliant now notifies recovery.
	if state := p.count(`SELECT count(*) FROM posture_verdict_states WHERE enrolment_id=$1 AND state='compliant' AND decisive_state='compliant'`, mac); state != 1 {
		t.Fatal("the recovery was not recorded")
	}
	fileVault("false")
	sweep(1)
	if alarms() != 2 {
		t.Fatalf("alarms after a recovery and a new failure = %d", alarms())
	}
	// Two concurrent sweeps across a new transition still record it once.
	fileVault("true")
	sweep(1) // direct non-compliant -> compliant now records recovery.
	fileVault("false")
	results := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, _ := p.service.Sweep(ctx)
			results <- n
		}()
	}
	wg.Wait()
	close(results)
	total := 0
	for n := range results {
		total += n
	}
	// A sweep that lost a race fails and leaves the change to the next one.
	settled, err := p.service.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if total += settled; alarms() != 3 || total != 1 {
		t.Fatalf("concurrent sweeps: %d alarms, %d reported", alarms(), total)
	}
	// Nothing was sent to any device.
	if n := p.count(`SELECT count(*) FROM mdm_commands`); n != commands {
		t.Fatalf("the sweep queued %d device commands", n-commands)
	}
}
