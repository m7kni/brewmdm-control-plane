package posture

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestCheckPolicyGraceKeepsFailingEvidenceWithoutEarlyVerdict(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	device := p.device(macSeed("false"))
	group := p.group("Grace devices", []uuid.UUID{device})
	request := CheckPolicyRequest{Name: "Grace", Platform: "macos", RuleIDs: []string{"storage-encryption"}, GroupIDs: []string{group.String()}}
	// Decode the policy option through its wire name so this proof can also run
	// against the original evaluator, which ignores the option.
	if err := json.Unmarshal([]byte(`{"graceDays":2}`), &request); err != nil {
		t.Fatal(err)
	}
	if _, err := p.service.CreateCheckPolicy(t.Context(), p.owner, request); err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	p.exec(`UPDATE mdm_inventory_facts SET observed_at=$2 WHERE enrolment_id=$1`, device, first)
	at := first.Add(time.Hour)
	var verdict Verdict
	err := p.service.run(t.Context(), pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, deviceColumns+` AND enrolment.id=$2`, policyPlatforms(), device)
		if err != nil {
			return err
		}
		devices, err := scanDevices(rows)
		if err != nil {
			return err
		}
		if len(devices) != 1 {
			t.Fatalf("fixture read %d devices, want one", len(devices))
		}
		devices[0].lastSeen = at
		evaluated, err := p.service.evaluate(ctx, tx, at, devices, nil, Limits{FactMaxAge: 24 * time.Hour, OfflineNonCompliant: 7 * 24 * time.Hour})
		if err != nil {
			return err
		}
		verdict = evaluated[0].Verdict
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	rule := ruleResult(t, verdict, "storage-encryption")
	if verdict.State == StateNonCompliant || rule.State == RuleNonCompliant {
		t.Fatalf("early non-compliance: device %s, rule %s", verdict.State, rule.State)
	}
	if len(rule.Evidence) != 1 || !rule.Evidence[0].ObservedAt.Equal(first) || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed {
		t.Fatalf("failing evidence was lost: %+v", rule.Evidence)
	}
	if verdict.Reason != ReasonGracePeriod || rule.GraceEndsAt == nil || !rule.GraceEndsAt.Equal(first.AddDate(0, 0, 2)) {
		t.Fatalf("missing or incorrect grace deadline: %+v", rule)
	}
}

func TestCheckPolicyGraceStartsWhenAnUnchangedOSReportFirstFailsTheCatalogueFloor(t *testing.T) {
	t.Parallel()
	checkPolicyGraceAtCatalogueFloor(t, false)
}

func TestCheckPolicyGraceKeepsEarlierCatalogueFailureWhenAFixedMinimumAlsoFails(t *testing.T) {
	t.Parallel()
	checkPolicyGraceAtCatalogueFloor(t, true)
}

func checkPolicyGraceAtCatalogueFloor(t *testing.T, overlapFixedMinimum bool) {
	t.Helper()
	p := startPosture(t)
	ctx := t.Context()
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	group := p.group("OS currency grace devices", []uuid.UUID{phone})
	request := CheckPolicyRequest{Name: "OS currency grace", Platform: "ios", RuleIDs: []string{"os-current"}, GroupIDs: []string{group.String()}, GraceDays: 1}
	if _, err := p.service.CreateCheckPolicy(ctx, p.owner, request); err != nil {
		t.Fatal(err)
	}
	if _, err := p.service.SetIOSUpdateDelay(ctx, p.owner, 2); err != nil {
		t.Fatal(err)
	}
	p.mustSavePeriod(evidencePeriodKey, 3*24*time.Hour, 0)
	p.service.limits.CatalogueMaxAge = 3 * 24 * time.Hour
	p.osWitness(phone, "iPhone15,2", "27.0")
	threshold := time.Date(2099, 1, 10, 0, 0, 0, 0, time.UTC)
	reported := threshold.Add(-24 * time.Hour)
	deadline := threshold.AddDate(0, 0, 1)
	p.exec(`UPDATE mdm_device_os_observations SET observed_at=$2
		WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, phone, reported)
	p.exec(`UPDATE posture_ios_update_settings SET changed_at=$1 WHERE singleton`, reported.Add(-2*time.Hour))
	// Both releases were in the accepted catalogue before the report. The newer
	// one starts to count exactly at midnight UTC, two days after its posting.
	body := []byte(`{"PublicAssetSets":{"iOS":[
		{"ProductVersion":"27.0","Build":"A","PostingDate":"2099-01-01","ExpirationDate":"2099-02-01","SupportedDevices":["iPhone15,2"]},
		{"ProductVersion":"27.1","Build":"B","PostingDate":"2099-01-08","ExpirationDate":"2099-02-01","SupportedDevices":["iPhone15,2"]}
	]}}`)
	acceptCatalogue := func(at time.Time) {
		t.Helper()
		snapshot := uuid.New()
		p.exec(`INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,fetched_at,response_status,content_type,body,body_sha256,parser_version)
			VALUES ($1,'https://gdmf.apple.com/v2/pmv',$2,200,'application/json',$3,sha256($3),1)`, snapshot, at, body)
		p.exec(`UPDATE mdm_software_update_catalogue_state SET current_snapshot_id=$1,last_success_at=snapshot.fetched_at,
			last_attempt_at=snapshot.fetched_at,next_attempt_at=snapshot.fetched_at+interval '24 hours',last_error_code=NULL
			FROM mdm_software_update_catalogue_snapshots snapshot WHERE snapshot.id=$1 AND singleton`, snapshot)
	}
	acceptCatalogue(reported.Add(-time.Hour))

	sweep := func(at time.Time, want RuleState, notices int) {
		t.Helper()
		p.exec(`UPDATE mdm_enrolments SET last_seen_at=$2 WHERE id=$1`, phone, at)
		if _, err := p.service.sweep(ctx, func(context.Context, pgx.Tx) (time.Time, error) { return at, nil }); err != nil {
			t.Fatal(err)
		}
		if n := p.count(`SELECT count(*) FROM posture_rule_result_states WHERE enrolment_id=$1 AND rule_id='os-current' AND state=$2`, phone, string(want)); n != 1 {
			t.Fatalf("at %s: swept OS rule is not %s", at, want)
		}
		if n := p.count(`SELECT count(*) FROM audit_events a JOIN outbox_events o ON o.payload->>'auditEventId'=a.id::text
			WHERE a.event_type='posture.device.non-compliant' AND a.subject_id=$1 AND o.topic='audit.event-recorded'`, phone); n != notices {
			t.Fatalf("at %s: non-compliance notifications=%d, want %d", at, n, notices)
		}
	}
	sweep(threshold.Add(-time.Second), RuleCompliant, 0)
	if overlapFixedMinimum {
		// Before a sweep sees the catalogue failure, another policy starts
		// failing the same report. Its later clock must not win.
		request.Name, request.MinimumOSVersion = "Fixed minimum over catalogue", "27.2"
		fixed, err := p.service.CreateCheckPolicy(ctx, p.owner, request)
		if err != nil {
			t.Fatal(err)
		}
		fixedAt := threshold.Add(time.Minute)
		p.exec(`UPDATE compliance_check_policy_revisions SET changed_at=$3 WHERE policy_id=$1 AND revision=$2`, fixed.ID, fixed.Revision, fixedAt)
		p.exec(`UPDATE compliance_check_policies SET updated_at=$2 WHERE id=$1`, fixed.ID, fixedAt)
	}
	at := threshold.Add(time.Hour)
	sweep(at, RuleUnknown, 0)
	if err := p.service.run(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, deviceColumns+` AND enrolment.id=$2`, policyPlatforms(), phone)
		if err != nil {
			return err
		}
		devices, err := scanDevices(rows)
		if err != nil {
			return err
		}
		limits, err := readLimits(ctx, tx)
		if err != nil {
			return err
		}
		evaluated, err := p.service.evaluate(ctx, tx, at, devices, nil, limits)
		if err != nil {
			return err
		}
		if len(evaluated) != 1 {
			t.Fatalf("read %d devices, want one", len(evaluated))
		}
		rule := ruleOf(t, evaluated[0], "os-current")
		if rule.State != RuleUnknown || rule.Reason != ReasonGracePeriod || rule.GraceEndsAt == nil || !rule.GraceEndsAt.Equal(deadline) {
			t.Fatalf("grace must end at %s: %+v", deadline, rule)
		}
		if len(rule.Evidence) != 1 || !rule.Evidence[0].ObservedAt.Equal(reported) || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed {
			t.Fatalf("the original OS evidence must be unchanged and now fail: %+v", rule.Evidence)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Refreshing the same catalogue cannot move the recorded start time.
	acceptCatalogue(deadline.Add(-time.Minute))
	sweep(deadline.Add(-time.Second), RuleUnknown, 0)
	sweep(deadline, RuleNonCompliant, 1)
	sweep(deadline.Add(time.Minute), RuleNonCompliant, 1)
}

func TestCheckPolicyGraceStartsWhenAnUnchangedOSReportFirstFailsTheFixedMinimum(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	group := p.group("Fixed minimum grace devices", []uuid.UUID{phone})
	request := CheckPolicyRequest{
		Name: "Fixed minimum grace", Platform: "ios", RuleIDs: []string{"os-current"},
		GroupIDs: []string{group.String()}, GraceDays: 1, OSVersionBounds: OSVersionBounds{MinimumOSVersion: "27.0"},
	}
	policy, err := p.service.CreateCheckPolicy(ctx, p.owner, request)
	if err != nil {
		t.Fatal(err)
	}
	p.mustSavePeriod(evidencePeriodKey, 3*24*time.Hour, 0)
	requiredAt := time.Date(2099, 1, 10, 12, 0, 0, 0, time.UTC)
	reported := requiredAt.Add(-25 * time.Hour)
	deadline := requiredAt.AddDate(0, 0, request.GraceDays)
	p.osWitness(phone, "iPhone15,2", "27.0")
	p.exec(`UPDATE mdm_device_os_observations SET observed_at=$2
		WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, phone, reported)

	// The Owner writes real revisions. Pin their stored clock to the sweep's
	// synthetic clock; the device keeps the same current-auth report throughout.
	stamp := func(at time.Time) {
		t.Helper()
		p.exec(`UPDATE compliance_check_policy_revisions SET changed_at=$3 WHERE policy_id=$1 AND revision=$2`, policy.ID, policy.Revision, at)
		p.exec(`UPDATE compliance_check_policies SET updated_at=$2 WHERE id=$1`, policy.ID, at)
	}
	stamp(reported.Add(-time.Hour))
	revise := func(at time.Time, name, minimum string) {
		t.Helper()
		request.ExpectedRevision, request.Name, request.MinimumOSVersion = policy.Revision, name, minimum
		var err error
		policy, err = p.service.UpdateCheckPolicy(ctx, p.owner, policy.ID, request)
		if err != nil {
			t.Fatal(err)
		}
		stamp(at)
	}
	sweep := func(at time.Time, want RuleState, notices int) {
		t.Helper()
		p.exec(`UPDATE mdm_enrolments SET last_seen_at=$2 WHERE id=$1`, phone, at)
		if _, err := p.service.sweep(ctx, func(context.Context, pgx.Tx) (time.Time, error) { return at, nil }); err != nil {
			t.Fatal(err)
		}
		if n := p.count(`SELECT count(*) FROM posture_rule_result_states WHERE enrolment_id=$1 AND rule_id='os-current' AND state=$2`, phone, string(want)); n != 1 {
			t.Fatalf("at %s: swept fixed-minimum OS rule is not %s", at, want)
		}
		if n := p.count(`SELECT count(*) FROM audit_events WHERE event_type='posture.device.non-compliant' AND subject_id=$1`, phone); n != notices {
			t.Fatalf("at %s: non-compliance audits=%d, want %d", at, n, notices)
		}
		if n := p.count(`SELECT count(*) FROM audit_events a JOIN outbox_events o ON o.payload->>'auditEventId'=a.id::text
			WHERE a.event_type='posture.device.non-compliant' AND a.subject_id=$1 AND o.topic='audit.event-recorded'`, phone); n != notices {
			t.Fatalf("at %s: non-compliance outbox events=%d, want %d", at, n, notices)
		}
	}
	sweep(requiredAt.Add(-time.Second), RuleCompliant, 0)
	revise(requiredAt, request.Name, "27.1")
	// The next revision does not change the requirement, even though it changes
	// updated_at and the spelling of the minimum. No sweep has run since the raise.
	revise(requiredAt.Add(time.Minute), "Renamed fixed minimum grace", "27.1.0")
	at := requiredAt.Add(2 * time.Minute)
	sweep(at, RuleUnknown, 0)
	if err := p.service.run(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, deviceColumns+` AND enrolment.id=$2`, policyPlatforms(), phone)
		if err != nil {
			return err
		}
		devices, err := scanDevices(rows)
		if err != nil {
			return err
		}
		limits, err := readLimits(ctx, tx)
		if err != nil {
			return err
		}
		evaluated, err := p.service.evaluate(ctx, tx, at, devices, nil, limits)
		if err != nil {
			return err
		}
		if len(evaluated) != 1 {
			t.Fatalf("read %d devices, want one", len(evaluated))
		}
		rule := ruleOf(t, evaluated[0], "os-current")
		if rule.State != RuleUnknown || rule.Reason != ReasonGracePeriod || rule.GraceEndsAt == nil || !rule.GraceEndsAt.Equal(deadline) {
			t.Fatalf("fixed-minimum grace must end at %s: %+v", deadline, rule)
		}
		if len(rule.Evidence) != 1 || !rule.Evidence[0].ObservedAt.Equal(reported) || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed {
			t.Fatalf("the original OS evidence must be unchanged and now fail: %+v", rule.Evidence)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// A later increase during the same recorded episode must not reset its deadline.
	revise(deadline.Add(-time.Minute), request.Name, "27.2")
	sweep(deadline.Add(-time.Second), RuleUnknown, 0)
	sweep(deadline, RuleNonCompliant, 1)
	sweep(deadline.Add(time.Minute), RuleNonCompliant, 1)
}

func TestCheckPolicyGraceUsesTheFirstViolatedOSMaximumAndTheReportClock(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	oldReport := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	newReport := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Minute})
	group := p.group("Fixed maximum grace devices", []uuid.UUID{oldReport, newReport})
	p.mustSavePeriod(evidencePeriodKey, 3*24*time.Hour, 0)
	policyAt := time.Date(2099, 1, 10, 12, 0, 0, 0, time.UTC)
	reported := policyAt.Add(-25 * time.Hour)
	laterReport := policyAt.Add(2 * time.Hour)
	deadline := policyAt.AddDate(0, 0, 1)

	observe := func(device uuid.UUID, version string, at time.Time) {
		t.Helper()
		p.osWitness(device, "iPhone15,2", version)
		p.exec(`UPDATE mdm_device_os_observations SET observed_at=$2
			WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, device, at)
	}
	observe(oldReport, "27.3", reported)
	observe(newReport, "27.1", reported)
	writePolicy := func(name string, initialAt, tightenedAt time.Time, maximum string) {
		t.Helper()
		request := CheckPolicyRequest{Name: name, Platform: "ios", RuleIDs: []string{"os-current"},
			GroupIDs: []string{group.String()}, GraceDays: 1,
			OSVersionBounds: OSVersionBounds{MinimumOSVersion: "27.0", MaximumOSVersion: "27.4"}}
		policy, err := p.service.CreateCheckPolicy(ctx, p.owner, request)
		if err != nil {
			t.Fatal(err)
		}
		p.exec(`UPDATE compliance_check_policy_revisions SET changed_at=$3 WHERE policy_id=$1 AND revision=$2`, policy.ID, policy.Revision, initialAt)
		request.ExpectedRevision, request.MaximumOSVersion = policy.Revision, maximum
		policy, err = p.service.UpdateCheckPolicy(ctx, p.owner, policy.ID, request)
		if err != nil {
			t.Fatal(err)
		}
		p.exec(`UPDATE compliance_check_policy_revisions SET changed_at=$3 WHERE policy_id=$1 AND revision=$2`, policy.ID, policy.Revision, tightenedAt)
		p.exec(`UPDATE compliance_check_policies SET updated_at=$2 WHERE id=$1`, policy.ID, tightenedAt)
	}
	// Both policies are in force before the first sweep. The stricter one
	// cannot erase the earlier failure against the first policy's ceiling.
	writePolicy("First ceiling", reported.Add(-time.Hour), policyAt, "27.2")
	writePolicy("Stricter ceiling", reported, policyAt.Add(time.Hour), "27.1")
	observe(newReport, "27.3", laterReport)

	sweep := func(at time.Time) {
		t.Helper()
		p.exec(`UPDATE mdm_enrolments SET last_seen_at=$2 WHERE id=ANY($1::uuid[])`, []uuid.UUID{oldReport, newReport}, at)
		if _, err := p.service.sweep(ctx, func(context.Context, pgx.Tx) (time.Time, error) { return at, nil }); err != nil {
			t.Fatal(err)
		}
	}
	assertOutcome := func(device uuid.UUID, want RuleState, notices int) {
		t.Helper()
		if n := p.count(`SELECT count(*) FROM posture_rule_result_states WHERE enrolment_id=$1 AND rule_id='os-current' AND state=$2`, device, string(want)); n != 1 {
			t.Fatalf("swept OS ceiling rule is not %s", want)
		}
		if n := p.count(`SELECT count(*) FROM audit_events a JOIN outbox_events o ON o.payload->>'auditEventId'=a.id::text
			WHERE a.event_type='posture.device.non-compliant' AND a.subject_id=$1 AND o.topic='audit.event-recorded'`, device); n != notices {
			t.Fatalf("OS ceiling notifications=%d, want %d", n, notices)
		}
	}

	sweep(laterReport)
	assertOutcome(oldReport, RuleUnknown, 0)
	assertOutcome(newReport, RuleUnknown, 0)
	for _, tc := range []struct {
		device             uuid.UUID
		observed, deadline time.Time
	}{
		{oldReport, reported, deadline},
		{newReport, laterReport, laterReport.AddDate(0, 0, 1)},
	} {
		rule := ruleResult(t, p.verdictAt(p.service, tc.device, laterReport), "os-current")
		if rule.Reason != ReasonGracePeriod || rule.GraceEndsAt == nil || !rule.GraceEndsAt.Equal(tc.deadline) {
			t.Fatalf("OS ceiling grace must end at %s: %+v", tc.deadline, rule)
		}
		if len(rule.Evidence) != 1 || !rule.Evidence[0].ObservedAt.Equal(tc.observed) || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed {
			t.Fatalf("failing OS evidence must keep its report time %s: %+v", tc.observed, rule)
		}
	}
	sweep(deadline.Add(-time.Microsecond))
	assertOutcome(oldReport, RuleUnknown, 0)
	// Lose the report exactly at expiry. A deadline alone is not proof of a
	// current failure. Restoring the same report must not start a new clock.
	p.exec(`DELETE FROM mdm_device_os_observations WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, oldReport)
	sweep(deadline)
	assertOutcome(oldReport, RuleUnknown, 0)
	missing := ruleResult(t, p.verdictAt(p.service, oldReport, deadline), "os-current")
	if missing.Reason != ReasonFactMissing || missing.GraceEndsAt != nil || len(missing.Evidence) != 0 {
		t.Fatalf("missing OS report is plain Unknown, not a confirmed failure: %+v", missing)
	}
	observe(oldReport, "27.3", reported)
	sweep(deadline)
	assertOutcome(oldReport, RuleNonCompliant, 1)
	assertOutcome(newReport, RuleUnknown, 0)
	sweep(laterReport.AddDate(0, 0, 1))
	assertOutcome(oldReport, RuleNonCompliant, 1)
	assertOutcome(newReport, RuleNonCompliant, 1)
}

func TestCheckPolicyGraceSweepNotifiesOnlyAtExpiryOfCurrentFailure(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	device := p.device(macSeed("false"))
	group := p.group("Grace devices", []uuid.UUID{device})
	request := CheckPolicyRequest{Name: "Grace", Platform: "macos", RuleIDs: []string{"storage-encryption"}, GroupIDs: []string{group.String()}, GraceDays: 2}
	if _, err := p.service.CreateCheckPolicy(t.Context(), p.owner, request); err != nil {
		t.Fatal(err)
	}
	first := time.Date(2099, 1, 10, 12, 0, 0, 0, time.UTC)
	end := first.AddDate(0, 0, request.GraceDays)
	observe := func(at time.Time, value string) {
		t.Helper()
		p.exec(`UPDATE mdm_inventory_facts SET observed_at=$2, value=$3::jsonb WHERE enrolment_id=$1 AND path=$4`, device, at, value, securityInfoFileVault)
	}
	sweep := func(at time.Time, want RuleState, notices int) {
		t.Helper()
		p.exec(`UPDATE mdm_enrolments SET last_seen_at=$2 WHERE id=$1`, device, at)
		_, err := p.service.sweep(t.Context(), func(context.Context, pgx.Tx) (time.Time, error) { return at, nil })
		if err != nil {
			t.Fatal(err)
		}
		if n := p.count(`SELECT count(*) FROM posture_rule_result_states WHERE enrolment_id=$1 AND rule_id='storage-encryption' AND state=$2`, device, string(want)); n != 1 {
			t.Fatalf("at %s: swept rule is not %s", at, want)
		}
		if n := p.count(`SELECT count(*) FROM audit_events a JOIN outbox_events o ON o.payload->>'auditEventId'=a.id::text
			WHERE a.event_type='posture.device.non-compliant' AND a.subject_id=$1 AND o.topic='audit.event-recorded'`, device); n != notices {
			t.Fatalf("at %s: non-compliance notifications=%d, want %d", at, n, notices)
		}
	}
	observe(first, "false")
	sweep(first.Add(time.Hour), RuleUnknown, 0)
	sweep(end.Add(-time.Hour), RuleStale, 0)
	// An exception spans the deadline, while the device sends fresh failure
	// evidence. Neither the exception nor the refresh starts a new period.
	p.exec(`INSERT INTO posture_exceptions (id,enrolment_id,policy_id,rule_id,granted_by,granted_at,expires_at)
		SELECT gen_random_uuid(),$1,'macos','storage-encryption',user_id,$2,$3 FROM access_assignments WHERE role='owner'`, device, end.Add(-time.Hour), end.Add(time.Hour))
	observe(end.Add(-time.Minute), "false")
	sweep(end, RuleExcepted, 0)
	sweep(end.Add(time.Hour), RuleNonCompliant, 1)
	sweep(end.Add(2*time.Hour), RuleNonCompliant, 1)
	observe(end.Add(3*time.Hour), "true")
	sweep(end.Add(3*time.Hour), RuleCompliant, 1)
	observe(end.Add(4*time.Hour), "false")
	sweep(end.Add(4*time.Hour), RuleUnknown, 1)
}
