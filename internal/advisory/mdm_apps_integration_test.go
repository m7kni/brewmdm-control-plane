package advisory

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

func TestMDMAppRefreshReportsEvidenceAndOverdueCriticalFindings(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, h)
	device, command, queue := uuid.New(), uuid.New(), uuid.New()
	ipad, mobileCommand, mobileQueue := uuid.New(), uuid.New(), uuid.New()
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('fixture-mac','macos','Mac',gen_random_uuid())`, nil},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture-mac','fixture-mac','device','fixture','fixture','a0',true,1)`, []any{device}},
		{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',clock_timestamp()+interval '1 hour')`, []any{command, command.String()}},
		{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, []any{queue, device, command}},
		{`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, []any{queue, device, command}},
		{`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
		 SELECT $1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/'||(a.ordinality-1)||'/'|| f.key,f.value,clock_timestamp()
		 FROM jsonb_array_elements($3::jsonb) WITH ORDINALITY a(item,ordinality) CROSS JOIN LATERAL jsonb_each(a.item) f`, []any{device, command, `[
		 {"Identifier":"org.mozilla.firefox","ShortVersion":"2.9","Version":"9000"},
		 {"Identifier":"test.example.other","ShortVersion":"2.9"},
		 {"Identifier":"org.videolan.vlc","ShortVersion":"2.9"},
		 {"Identifier":"org.videolan.vlc","ShortVersion":"3.0"},
		 {"Identifier":"test.example.no-version"}]`}},
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('fixture-tablet','ios','iPad',gen_random_uuid())`, nil},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture-tablet','fixture-tablet','device','fixture','fixture','a0',true,1)`, []any{ipad}},
		{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',clock_timestamp()+interval '1 hour')`, []any{mobileCommand, mobileCommand.String()}},
		{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, []any{mobileQueue, ipad, mobileCommand}},
		{`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, []any{mobileQueue, ipad, mobileCommand}},
		{`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES
		 ($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList',
		 '{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Identifier":"org.mozilla.firefox","ShortVersion":"3.0"}]}',clock_timestamp())`, []any{ipad, mobileCommand}},
	} {
		if _, err := pool.Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	provider := &mdmAppFixtureProvider{}
	service := NewService(pool, NewCuratedMapper(), provider)
	publisher := &notificationPublisherStub{}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	receipt, err := service.Refresh(ctx)
	if err != nil || receipt.FindingCount != 1 || receipt.UnmappedCount != 5 {
		t.Fatalf("Refresh() = %#v, %v; want one finding and five unassessed app versions", receipt, err)
	}
	if len(provider.received) != 1 || provider.received[0].Ecosystem != "CPE" || provider.received[0].Name != "cpe:2.3:a:mozilla:firefox" || provider.received[0].Version != "2.9" {
		t.Fatalf("provider coordinates = %#v; want only the mapped product and release", provider.received)
	}
	reader := NewReadService(pool, 20)
	overview, err := reader.Overview(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(overview)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		AppAssessments *struct {
			Items []struct {
				EnrolmentID, Identity, Platform, State     string
				InstalledVersion, AdvisoryID, FixedVersion *string
			}
		}
	}
	if err := json.Unmarshal(payload, &wire); err != nil || wire.AppAssessments == nil {
		t.Fatalf("missing app assessments: %v", err)
	}
	states := map[string]int{}
	for _, item := range wire.AppAssessments.Items {
		if item.Platform == "ipados" && item.EnrolmentID != ipad.String() || item.Platform != "ipados" && item.EnrolmentID != device.String() {
			t.Fatalf("wrong enrolment: %#v", item)
		}
		states[item.Platform+":"+item.Identity+":"+item.State]++
		if item.State == "findings" && (item.InstalledVersion == nil || *item.InstalledVersion != "2.9" || item.AdvisoryID == nil || *item.AdvisoryID != "CVE-2099-1020" || item.FixedVersion == nil || *item.FixedVersion != "2.10") {
			t.Fatalf("wrong finding: %#v", item)
		}
	}
	if !reflect.DeepEqual(states, map[string]int{"macos:org.mozilla.firefox:findings": 1, "macos:test.example.other:unmapped": 1, "macos:org.videolan.vlc:unmapped": 2, "macos:test.example.no-version:unmapped": 1, "ipados:org.mozilla.firefox:unmapped": 1}) {
		t.Fatalf("displayed app states = %v", states)
	}
	if !reflect.DeepEqual(publisher.events, []notification.EventType{notification.VulnerabilityCriticalFound}) {
		t.Fatalf("events = %v; want one critical vulnerability notification", publisher.events)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE advisory_finding_transitions SET occurred_at=clock_timestamp()-interval '2 days' WHERE refresh_id=$1 AND device_id=$2`, receipt.ID, device); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
	 VALUES('compliance.criticalVulnerabilityGraceDays','1',1,$1,$2,clock_timestamp()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, owner.UserID, owner.ID); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	postureReader, err := posture.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	view, err := postureReader.Device(ctx, owner, device.String())
	if err != nil || view.Device.DeviceID != nil {
		t.Fatalf("Device() = %#v, %v; want an MDM-only Mac", view.Device, err)
	}
	assertOverdueMDMAppRule(t, view)
	// A fleet-wide acceptance of the CVE clears the overdue app finding.
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_risk_acceptances(id,advisory_id,reason,accepted_at,expires_at) VALUES(gen_random_uuid(),'CVE-2099-1020','accepted for the fixture',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 day')`); err != nil {
		t.Fatal(err)
	}
	accepted, err := postureReader.Device(ctx, owner, device.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range accepted.Device.Verdict.Rules {
		if rule.RuleID == "critical-vulnerabilities" && rule.State == posture.RuleNonCompliant {
			t.Fatalf("accepted CVE still fails critical-vulnerabilities: %#v", rule)
		}
	}
	// A partial answer keeps the app's finding and says the answer was incomplete.
	provider.incomplete = true
	if _, err := service.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	partial, err := reader.Overview(ctx, owner)
	if err != nil || partial.AppAssessments == nil || !slices.ContainsFunc(partial.AppAssessments.Items, func(item AppAssessment) bool {
		return item.State == "provider-unavailable" && item.AdvisoryID != nil && *item.AdvisoryID == "CVE-2099-1020"
	}) {
		t.Fatalf("partial app answer = %+v, %v; want its finding, marked incomplete", partial.AppAssessments, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1 AND request_type='InstalledApplicationList'`, device); err != nil {
		t.Fatal(err)
	}
	withdrawn, err := reader.Overview(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	payload, err = json.Marshal(withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	wire.AppAssessments = nil
	if err := json.Unmarshal(payload, &wire); err != nil || wire.AppAssessments == nil || len(wire.AppAssessments.Items) != 1 || wire.AppAssessments.Items[0].Platform != "ipados" {
		t.Fatalf("withdrawn Mac inventory must not still appear current: %+v, %v", wire.AppAssessments, err)
	}
}

func TestPartialCriticalAppFindingOutranksACompleteLowOne(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, h)
	device, command, queue := uuid.New(), uuid.New(), uuid.New()
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('fixture-mac','macos','Mac',gen_random_uuid())`, nil},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture-mac','fixture-mac','device','fixture','fixture','a0',true,1)`, []any{device}},
		{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',clock_timestamp()+interval '1 hour')`, []any{command, command.String()}},
		{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, []any{queue, device, command}},
		{`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, []any{queue, device, command}},
		{`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES
		 ($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/0/Identifier','"org.mozilla.firefox"',clock_timestamp()),
		 ($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/0/ShortVersion','"2.9"',clock_timestamp()),
		 ($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/1/Identifier','"org.videolan.vlc"',clock_timestamp()),
		 ($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/1/ShortVersion','"3.0"',clock_timestamp())`, []any{device, command}},
	} {
		if _, err := pool.Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	if receipt, err := NewService(pool, NewCuratedMapper(), partialAppProvider{}).Refresh(ctx); err != nil || receipt.FindingCount != 2 {
		t.Fatalf("Refresh() = %#v, %v; want both findings", receipt, err)
	}
	overview, err := NewReadService(pool, 1).Overview(ctx, owner)
	if err != nil || overview.AppAssessments == nil || len(overview.AppAssessments.Items) != 1 || !overview.AppAssessments.Truncated {
		t.Fatalf("Overview() = %+v, %v; want one app row and more behind it", overview.AppAssessments, err)
	}
	if item := overview.AppAssessments.Items[0]; item.AdvisoryID == nil || *item.AdvisoryID != "CVE-2099-2002" || item.State != "provider-unavailable" {
		t.Fatalf("the only visible app row = %s %s; want the critical finding from the partial answer", item.Identity, item.State)
	}
}

// partialAppProvider gives a complete answer with a low finding for one app and
// a partial answer with a critical finding for the other.
type partialAppProvider struct{}

func (partialAppProvider) Query(_ context.Context, packages []MappedPackage) (ProviderResult, error) {
	result := ProviderResult{Provider: "nvd", State: ProviderAvailable, Incomplete: map[PackageIdentity]struct{}{}}
	for _, pkg := range packages {
		finding := Finding{Identity: pkg.Identity, AdvisoryID: "CVE-2099-2001", Severity: "LOW", Source: "nvd.nist.gov", AffectedRange: "[]", MappingConfidence: ConfidenceCurated}
		if pkg.Identity.Name == "cpe:2.3:a:videolan:vlc_media_player" {
			finding.AdvisoryID, finding.Severity = "CVE-2099-2002", "CRITICAL"
			result.Incomplete[pkg.Identity] = struct{}{}
		}
		result.Findings = append(result.Findings, finding)
	}
	return result, nil
}

func assertOverdueMDMAppRule(t *testing.T, view posture.DeviceView) {
	t.Helper()
	for _, rule := range view.Device.Verdict.Rules {
		if rule.RuleID == "critical-vulnerabilities" && rule.State == posture.RuleNonCompliant && rule.Reason == posture.ReasonValueMismatch {
			return
		}
	}
	t.Fatalf("overdue MDM app did not fail the existing critical-vulnerabilities rule: %#v", view.Device.Verdict.Rules)
}

func TestMDMAppFindingResolvesWhenTheAppIsUninstalled(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	device, command, queue := uuid.New(), uuid.New(), uuid.New()
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('fixture-mac','macos','Mac',gen_random_uuid())`, nil},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture-mac','fixture-mac','device','fixture','fixture','a0',true,1)`, []any{device}},
		{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',clock_timestamp()+interval '1 hour')`, []any{command, command.String()}},
		{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, []any{queue, device, command}},
		{`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, []any{queue, device, command}},
		{`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
		 SELECT $1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/'||(a.ordinality-1)||'/'|| f.key,f.value,clock_timestamp()
		 FROM jsonb_array_elements($3::jsonb) WITH ORDINALITY a(item,ordinality) CROSS JOIN LATERAL jsonb_each(a.item) f`, []any{device, command, `[
		 {"Identifier":"org.mozilla.firefox","ShortVersion":"2.9"},
		 {"Identifier":"test.example.other","ShortVersion":"1.0"}]`}},
	} {
		if _, err := pool.Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	service := NewService(pool, NewCuratedMapper(), &mdmAppFixtureProvider{})
	if receipt, err := service.Refresh(ctx); err != nil || receipt.FindingCount != 1 {
		t.Fatalf("Refresh() = %#v, %v; want one finding", receipt, err)
	}
	// The Mac still reports its application list, now without Firefox.
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path LIKE 'InstalledApplicationList/InstalledApplicationList/0/%'`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	assertStoredTransitions(ctx, t, h, []storedTransition{
		{kind: transitionDetected, versions: `["2.9"]`},
		{kind: transitionResolved, reason: resolutionUninstalled, versions: `["2.9"]`},
	})
}

func TestMDMAppMissingInventoryDoesNotResolveAndUninstallPreventsExpiryNotice(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, h)
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	uninstalledMac, missingMac, group := uuid.New(), uuid.New(), uuid.New()
	for _, dev := range []struct {
		id      uuid.UUID
		channel string
	}{
		{uninstalledMac, "fixture-mac-uninstalled"},
		{missingMac, "fixture-mac-missing"},
	} {
		command, queue := uuid.New(), uuid.New()
		for _, step := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES($1,'macos','Mac',gen_random_uuid())`, []any{dev.channel}},
			{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','fixture','fixture','a0',true,1)`, []any{dev.id, dev.channel}},
			{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',clock_timestamp()+interval '1 hour')`, []any{command, command.String()}},
			{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, []any{queue, dev.id, command}},
			{`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, []any{queue, dev.id, command}},
			{`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
			  SELECT $1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/'||(a.ordinality-1)||'/'||f.key,f.value,clock_timestamp()
			  FROM jsonb_array_elements($3::jsonb) WITH ORDINALITY a(item,ordinality) CROSS JOIN LATERAL jsonb_each(a.item) f`,
				[]any{dev.id, command, `[{"Identifier":"org.mozilla.firefox","ShortVersion":"2.9"},{"Identifier":"test.example.other","ShortVersion":"1.0"}]`}},
		} {
			if _, err := pool.Exec(ctx, step.sql, step.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `WITH created AS (
		INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES ($1,'Uninstall expiry group',1,$2,$3,$3) RETURNING id
	) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
	SELECT id,1,'Uninstall expiry group',decode(repeat('12',32),'hex'),$2,$3 FROM created`, group, owner.UserID, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, uninstalledMac); err != nil {
		t.Fatal(err)
	}
	service := NewService(pool, NewCuratedMapper(), &mdmAppFixtureProvider{})
	publisher := &notificationPublisherStub{}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	if receipt, err := service.Refresh(ctx); err != nil || receipt.FindingCount != 2 {
		t.Fatalf("first Refresh() = %#v, %v; want two findings", receipt, err)
	}
	expiresAt := now.Add(time.Hour).UTC().Truncate(time.Microsecond)
	grantID, err := service.AcceptRisk(ctx, owner, RiskAcceptance{
		AdvisoryID: "CVE-2099-1020",
		GroupID:    group.String(),
		Reason:     "accepted before uninstall",
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		t.Fatalf("AcceptRisk() = %v; want nil", err)
	}
	// uninstalledMac removes Firefox while continuing to report its app list;
	// missingMac loses its InstalledApplicationList inventory completely.
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path LIKE 'InstalledApplicationList/InstalledApplicationList/0/%'`, uninstalledMac); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1 AND request_type='InstalledApplicationList'`, missingMac); err != nil {
		t.Fatal(err)
	}
	if receipt, err := service.Refresh(ctx); err != nil || receipt.FindingCount != 0 {
		t.Fatalf("second Refresh() = %#v, %v; want zero current findings", receipt, err)
	}
	readTransitions := func(enrolment uuid.UUID) []storedTransition {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT transition_kind,COALESCE(resolution_reason,''),installed_versions::text FROM advisory_finding_transitions WHERE device_id=$1 ORDER BY transition_sequence`, enrolment)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []storedTransition
		for rows.Next() {
			var item storedTransition
			if err := rows.Scan(&item.kind, &item.reason, &item.versions); err != nil {
				t.Fatal(err)
			}
			got = append(got, item)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}
	wantUninstalled := []storedTransition{
		{kind: transitionDetected, versions: `["2.9"]`},
		{kind: transitionResolved, reason: resolutionUninstalled, versions: `["2.9"]`},
	}
	if got := readTransitions(uninstalledMac); !reflect.DeepEqual(got, wantUninstalled) {
		t.Fatalf("uninstalledMac transitions = %#v; want %#v", got, wantUninstalled)
	}
	wantMissing := []storedTransition{
		{kind: transitionDetected, versions: `["2.9"]`},
	}
	if got := readTransitions(missingMac); !reflect.DeepEqual(got, wantMissing) {
		t.Fatalf("missingMac transitions = %#v; want %#v", got, wantMissing)
	}
	publisher.events, publisher.ids = nil, nil
	if err := service.publishRiskExpiries(ctx, expiresAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var processed, notified bool
	if err := pool.QueryRow(ctx, `SELECT expiry_processed, expiry_notified FROM advisory_risk_acceptances WHERE id=$1`, grantID).Scan(&processed, &notified); err != nil {
		t.Fatal(err)
	}
	if !processed || notified || len(publisher.events) != 0 {
		t.Fatalf("expiry after uninstall: processed=%t notified=%t events=%v; want processed=true notified=false no events", processed, notified, publisher.events)
	}
}

type mdmAppFixtureProvider struct {
	received   []PackageIdentity
	incomplete bool
}

func (f *mdmAppFixtureProvider) Query(_ context.Context, packages []MappedPackage) (ProviderResult, error) {
	result := ProviderResult{Provider: "nvd", State: ProviderAvailable}
	for _, pkg := range packages {
		f.received = append(f.received, pkg.Identity)
		if f.incomplete {
			result.Incomplete = map[PackageIdentity]struct{}{pkg.Identity: {}}
		}
		if pkg.Identity.Name == "cpe:2.3:a:mozilla:firefox" && pkg.Identity.Version == "2.9" {
			result.Findings = append(result.Findings, Finding{Identity: pkg.Identity, AdvisoryID: "CVE-2099-1020", Severity: "CRITICAL", Source: "nvd.nist.gov", FixedVersion: "2.10", AffectedRange: "[]", MappingConfidence: ConfidenceCurated})
		}
	}
	return result, nil
}
