package ownerread

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func TestDashboardIncludesMDMOnlyAndCountsDualDevicesOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	now := time.Now().UTC().Truncate(time.Microsecond)
	recent, old := now.Add(-time.Hour), now.AddDate(0, -1, 0)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	enrol := func(channel, state string, seen time.Time, currentGeneration, active bool) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,authentication_generation) VALUES ($1,'macos','Mac','macOS',gen_random_uuid())`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,last_seen_at,enabled,token_update_tally,topic,push_magic,token_hex)
 VALUES ($1,$2,$2,'device',$3,$4,CASE WHEN $4 THEN 1 ELSE 0 END,CASE WHEN $4 THEN 'topic' END,CASE WHEN $4 THEN 'magic' END,CASE WHEN $4 THEN 'aa' END)`, id, channel, seen, active)
		if state != "" {
			exec(`INSERT INTO posture_verdict_states(enrolment_id,policy_id,state,decisive_state,changed_at,evaluated_at,authentication_generation)
 SELECT $1,'macos',$2,CASE WHEN $2='compliant' THEN 'compliant' ELSE 'non-compliant' END,$3,$3,
        CASE WHEN $4 THEN authentication_generation ELSE gen_random_uuid() END
 FROM mdm_devices WHERE device_channel_id=$5`, id, state, recent, currentGeneration, channel)
		}
		return id
	}
	read := func(current, stale, deviations int64) Dashboard {
		t.Helper()
		dashboard, err := service.Dashboard(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		if tile := dashboard.Liveness; tile == nil || tile.Current != current || tile.Stale != stale || tile.NeverSeen == nil || *tile.NeverSeen != 0 || tile.ObservedAt == nil || !tile.ObservedAt.Equal(recent) {
			t.Fatalf("liveness = %+v; want current %d, stale %d, latest contact %s", tile, current, stale, recent)
		}
		if tile := dashboard.PolicyDeviation; tile == nil || tile.Count != deviations || tile.ObservedAt == nil || !tile.ObservedAt.Equal(recent) {
			t.Fatalf("policy deviations = %+v; want %d at %s", tile, deviations, recent)
		}
		return dashboard
	}
	contact := enrol("mdm-recent-connect", "non-compliant", old, true, true)
	exec(`INSERT INTO mdm_enrolment_connects(enrolment_id,last_connect_at) VALUES ($1,$2)`, contact, recent)
	enrol("mdm-stale", "stale", old, true, true)
	enrol("mdm-reenrolled", "non-compliant", recent, false, true)
	enrol("mdm-pending", "non-compliant", recent, true, false)
	read(2, 1, 1)

	agent := func(name string, seen time.Time) string {
		t.Helper()
		id := seedOwnerReadDevice(ctx, t, harness, owner.UserID, name, "lab", old)
		exec(`UPDATE managed_endpoints SET last_seen_at=$2, first_authoritative_activity_at=$2 WHERE id=$1`, id, seen)
		return id
	}
	agent("agent-only", recent)
	dual := agent("dual-channel", recent)
	homebrewOnly := agent("dual-channel-homebrew-failure", recent)
	pair := func(id, channel, posture string) {
		t.Helper()
		enrol(channel, posture, old, true, true)
		exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES (gen_random_uuid(),$1,$2,'verified','verified','{}',decode(repeat('ab',32),'hex'),$3)`, channel, id, recent)
		execution := uuid.New()
		exec(`INSERT INTO homebrew_containment_reports(device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,outcome,compliance_status,accepted_at)
 VALUES ($1,$2,decode(repeat('ab',32),'hex'),'install','formula','example',1,'envelope','plan','pre','target-denied','non-compliant',$3)`, id, execution, recent)
		exec(`INSERT INTO device_homebrew_compliance_state(device_id,status,first_violation_at,last_violation_at,latest_execution_id,latest_outcome,updated_at)
 VALUES ($1,'non-compliant',$2,$2,$3,'target-denied',$2)`, id, recent, execution)
	}
	pair(dual, "mdm-on-dual", "non-compliant")
	pair(homebrewOnly, "mdm-on-homebrew-failure", "compliant")
	dashboard := read(5, 1, 3)
	payload, err := json.Marshal(dashboard)
	if err != nil {
		t.Fatal(err)
	}
	// Assert the public channel breakdown without depending on Go field names.
	type channels struct{ AgentOnly, MDMOnly, DualChannel int64 }
	type finding struct {
		ID, Source    string
		Homebrew, MDM bool
	}
	var projected struct {
		Liveness        struct{ CurrentByManagement, StaleByManagement channels }
		PolicyDeviation struct {
			ByManagement                 channels
			StalePosture, UnknownPosture int64
			Devices                      []finding
		}
	}
	if err := json.Unmarshal(payload, &projected); err != nil {
		t.Fatal(err)
	}
	if projected.Liveness.CurrentByManagement != (channels{AgentOnly: 1, MDMOnly: 2, DualChannel: 2}) || projected.Liveness.StaleByManagement != (channels{MDMOnly: 1}) {
		t.Fatalf("liveness breakdown: %s", payload)
	}
	policy := projected.PolicyDeviation
	if policy.ByManagement != (channels{MDMOnly: 1, DualChannel: 2}) || policy.StalePosture != 1 || policy.UnknownPosture != 1 {
		t.Fatalf("policy breakdown: %s", payload)
	}
	want := map[string]finding{
		contact.String(): {ID: contact.String(), Source: "enrolment", MDM: true},
		dual:             {ID: dual, Source: "agent", Homebrew: true, MDM: true},
		homebrewOnly:     {ID: homebrewOnly, Source: "agent", Homebrew: true},
	}
	if len(policy.Devices) != len(want) {
		t.Fatalf("combined drill-down: %s", payload)
	}
	for _, found := range policy.Devices {
		if found != want[found.ID] {
			t.Fatalf("drill-down device = %+v, want %+v", found, want[found.ID])
		}
		delete(want, found.ID)
	}
	fleetOnly := seedOwnerReadCustomRole(ctx, t, harness, owner, authz.FleetRead)
	restricted, err := service.Dashboard(ctx, fleetOnly)
	if err != nil || restricted.PolicyDeviation != nil || restricted.Liveness == nil || restricted.Liveness.Current != 5 {
		t.Fatalf("fleet-only dashboard = %+v, %v", restricted, err)
	}
}

func TestDashboardOutdatedTileReadsPackageRollups(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	observed := time.Date(2026, time.January, 3, 1, 0, 0, 0, time.UTC)
	_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_package_rollups (kind,tap_key,token,devices_installed,outdated_devices,as_of) VALUES ('formula','', 'alpha',3,3,$1), ('cask','example/tap','beta',1,1,$2), ('formula','','current',1,0,$3)`, observed, observed.Add(-time.Hour), observed.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	dashboard, err := service.Dashboard(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	tile := dashboard.OutdatedPackages
	if tile == nil || tile.Count != 2 || tile.ObservedAt == nil || !tile.ObservedAt.Equal(observed) || len(tile.Packages) != 2 {
		t.Fatalf("outdated tile = %+v", tile)
	}
	if tile.Packages[0] != (DashboardPackage{Kind: "formula", Identity: "alpha", DeviceCount: 3}) || tile.Packages[1] != (DashboardPackage{Kind: "cask", Identity: "example/tap/beta", DeviceCount: 1}) {
		t.Fatalf("outdated package order = %+v", tile.Packages)
	}
}

func TestDashboardOperationsTileIgnoresOldTerminalTargets(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	now := time.Now().UTC().Truncate(time.Second)
	seedOperation := func() uuid.UUID {
		t.Helper()
		operation := uuid.New()
		request := operation.String()
		digest := sha256.Sum256([]byte(request))
		_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at) VALUES ($1,'console-user',$2,'homebrew-install','formula','test', $3,$3,$4,$5,1,$6,$7)`, operation, owner.UserID, []byte("test"), digest[:], []byte(request), now.Add(-96*time.Hour), now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return operation
	}
	assertLatestFailure := func(wantID uuid.UUID, wantAt time.Time) {
		t.Helper()
		dashboard, err := service.Dashboard(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		if dashboard.Operations == nil {
			t.Fatal("operations tile missing")
		}
		encoded, err := json.Marshal(dashboard.Operations)
		if err != nil {
			t.Fatal(err)
		}
		var tile struct {
			LatestFailure *struct {
				OperationID *uuid.UUID `json:"operationId"`
				ObservedAt  time.Time  `json:"observedAt"`
			} `json:"latestFailure"`
		}
		if err := json.Unmarshal(encoded, &tile); err != nil {
			t.Fatal(err)
		}
		failure := tile.LatestFailure
		switch {
		case wantAt.IsZero():
			if failure != nil {
				t.Errorf("empty dashboard projected a failure: %s", encoded)
			}
		case failure == nil:
			t.Errorf("latest failure missing, want operation %s at %s", wantID, wantAt)
		case !failure.ObservedAt.Equal(wantAt) || (wantID == uuid.Nil && failure.OperationID != nil) ||
			(wantID != uuid.Nil && (failure.OperationID == nil || *failure.OperationID != wantID)):
			t.Errorf("latest failure = %s, want operation %s (nil UUID means no unique parent) at %s", encoded, wantID, wantAt)
		}
	}
	assertLatestFailure(uuid.Nil, time.Time{})
	operation := seedOperation()
	for i, target := range []struct {
		state    string
		created  time.Time
		terminal *time.Time
	}{
		{state: "running", created: now.Add(-30 * time.Minute)},
		{state: "queued", created: now.Add(-2 * time.Hour)},
		{state: "failed", created: now.Add(-48 * time.Hour), terminal: timePointer(now.Add(-23 * time.Hour))},
		{state: "failed", created: now.Add(-96 * time.Hour), terminal: timePointer(now.Add(-25 * time.Hour))},
		{state: "failed", created: now.Add(-96 * time.Hour), terminal: timePointer(now.Add(-72 * time.Hour))},
		{state: "succeeded", created: now.Add(-2 * time.Hour), terminal: timePointer(now.Add(-10 * time.Minute))},
	} {
		device := seedOwnerReadDevice(ctx, t, harness, owner.UserID, fmt.Sprintf("dashboard-operation-%d", i), "lab", now.Add(-96*time.Hour))
		var key string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM device_keys WHERE device_id=$1`, device).Scan(&key); err != nil {
			t.Fatal(err)
		}
		initialState := target.state
		if initialState == "running" {
			initialState = "queued"
		}
		_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at,terminal_at,terminal_disposition) VALUES ($1,$2,$3,$4,1,0,$4,$5,$6,$6,$7,CASE WHEN $7::timestamptz IS NULL THEN NULL ELSE 'test' END)`, operation, device, key, []byte("test"), initialState, target.created, target.terminal)
		if err != nil {
			t.Fatal(err)
		}
		if target.state == "running" {
			attempt := uuid.New()
			_, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO operation_delivery_attempts (id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at) VALUES ($1,$2,$3,1,$4,$4,'running',$5,$6)`, attempt, operation, device, []byte("test"), target.created, now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE operation_targets SET state='running',current_delivery_attempt_id=$3 WHERE operation_id=$1 AND endpoint_id=$2`, operation, device, attempt); err != nil {
				t.Fatal(err)
			}
		}
	}
	dashboard, err := service.Dashboard(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	tile := dashboard.Operations
	if tile == nil || tile.Running != 1 || tile.Queued != 1 || tile.RecentlyFailed != 1 || tile.ObservedAt == nil || !tile.ObservedAt.Equal(now.Add(-30*time.Minute)) {
		t.Fatalf("operations tile = %+v", tile)
	}
	assertLatestFailure(operation, now.Add(-23*time.Hour))

	seedFailure := func(operation uuid.UUID, name string, terminalAt time.Time) {
		t.Helper()
		device := seedOwnerReadDevice(ctx, t, harness, owner.UserID, name, "lab", now.Add(-96*time.Hour))
		_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at,terminal_at,terminal_disposition) SELECT $1,$2,id,$3,1,0,$3,'failed',$4,$4,$5,'test' FROM device_keys WHERE device_id=$2`, operation, device, []byte("test"), now.Add(-48*time.Hour), terminalAt)
		if err != nil {
			t.Fatal(err)
		}
	}
	finished := seedOperation()
	finishedAt := now.Add(-time.Hour)
	seedFailure(finished, "dashboard-operation-tie-one", finishedAt)
	seedFailure(finished, "dashboard-operation-tie-two", finishedAt)
	assertLatestFailure(finished, finishedAt)
	seedFailure(operation, "dashboard-operation-tie-three", finishedAt)
	assertLatestFailure(uuid.Nil, finishedAt)
	seedFailure(seedOperation(), "dashboard-old-failure", now.Add(-26*time.Hour))
	dashboard, err = service.Dashboard(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(dashboard.Operations)
	if err != nil {
		t.Fatal(err)
	}
	var summary struct {
		CompletedFailures struct {
			Count      int
			ObservedAt time.Time
		}
	}
	if err := json.Unmarshal(data, &summary); err != nil || summary.CompletedFailures.Count != 1 || summary.CompletedFailures.ObservedAt.Before(now) {
		t.Fatalf("completed failures = %s, %v", data, err)
	}
}

func TestDashboardCountsOnlyAgentsBehindTheActiveRelease(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)

	for _, version := range []string{
		"1.2.3-wave16.aaaa",
		"1.2.3-wave17.aaaa",
		"1.2.3",
		"1.2.4-wave18.aaaa",
		"not-a-version",
	} {
		deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, version, "lab", time.Date(2026, time.January, 3, 1, 0, 0, 0, time.UTC))
		seedOwnerReadInventory(ctx, t, harness, deviceID)
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE homebrew_inventory_observations SET agent_version = $2 WHERE device_id = $1`, deviceID, version); err != nil {
			t.Fatalf("set agent version %q: %v", version, err)
		}
	}
	releaseID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_releases (id, release_version, endpoint_update_variant, created_by_user_id, created_at) VALUES ($1, '1.2.3', 'test', $2, clock_timestamp())`, releaseID, owner.UserID); err != nil {
		t.Fatalf("seed active release: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_rollout_rings (release_id, ring, state, updated_at) VALUES ($1, 'broad', 'active', clock_timestamp())`, releaseID); err != nil {
		t.Fatalf("seed active rollout: %v", err)
	}

	dashboard, err := service.Dashboard(ctx, owner)
	if err != nil {
		t.Fatalf("Dashboard() error = %v", err)
	}
	if dashboard.AgentReleaseMismatch == nil || dashboard.AgentReleaseMismatch.Count != 2 || dashboard.AgentReleaseMismatch.ObservedAt == nil {
		t.Fatalf("agent version tile = %#v", dashboard.AgentReleaseMismatch)
	}
}

func TestDashboardAgentMismatchGroupsPreserveCountAndObservation(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	base := time.Date(2026, time.January, 4, 1, 0, 0, 0, time.UTC)
	for i, version := range []string{"1.0.0", "1.0.0", "2.0.0"} {
		device := seedOwnerReadDevice(ctx, t, harness, owner.UserID, fmt.Sprintf("dashboard-version-%d", i), "lab", base)
		seedOwnerReadInventoryWithAgentVersion(ctx, t, harness, device, version)
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_homebrew_inventory_heads SET collected_at=$2 WHERE device_id=$1`, device, base.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	// Linux uses native packages, even when the stored ring and version
	// happen to match a Mac that is behind its release.
	for _, name := range []string{"Ubuntu", "Fedora"} {
		id := seedOwnerReadDeviceWithPlatform(ctx, t, harness, owner.UserID, name, "lab", "linux", base)
		seedOwnerReadInventoryWithAgentVersion(ctx, t, harness, id, "1.0.0")
	}
	release := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_releases (id,release_version,endpoint_update_variant,created_by_user_id,created_at) VALUES ($1,'2.0.0','test',$2,$3)`, release, owner.UserID, base); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_rollout_rings (release_id,ring,state,updated_at) VALUES ($1,'broad','active',$2)`, release, base); err != nil {
		t.Fatal(err)
	}
	dashboard, err := service.Dashboard(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for filter, want := range map[string]int{"agentReleaseMismatch": 2, "ring": 3, "platform": 2} {
		value := map[string]string{"agentReleaseMismatch": "true", "ring": "broad", "platform": "linux"}[filter]
		page, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: map[string]string{filter: value}})
		if err != nil || len(page.Items) != want {
			t.Errorf("%s matched %d devices, want %d: %v", filter, len(page.Items), want, err)
		}
		for _, item := range page.Items {
			if (item.Platform == "linux") != (filter == "platform") {
				t.Errorf("unexpected %s device in %s results", item.Platform, filter)
			}
		}
	}
	tile := dashboard.AgentReleaseMismatch
	if tile == nil || tile.Count != 2 || tile.ObservedAt == nil || !tile.ObservedAt.Equal(base.Add(time.Hour)) {
		t.Fatalf("agent mismatch tile = %+v", tile)
	}
}

func TestDashboardTreatsMalformedDeclarationCategoryAsUnknown(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)

	expiry := time.Now().UTC().Add(45 * 24 * time.Hour).Truncate(time.Second)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_instance_credentials (credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint) VALUES ('push-certificate','test-reference','test-version','test-topic',$1,'test-account')`, expiry); err != nil {
		t.Fatalf("seed MDM push expiry: %v", err)
	}

	engine := declarative.NewPostgresEngine(harness.ApplicationPool(), false)
	ingest := func(channelID, report string) uuid.UUID {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES ($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channelID); err != nil {
			t.Fatalf("seed MDM device %q: %v", channelID, err)
		}
		enrolmentID := uuid.New()
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','com.example.test','push-magic','aa',true,1,true)`, enrolmentID, channelID); err != nil {
			t.Fatalf("seed MDM enrolment %q: %v", channelID, err)
		}
		if err := engine.Enable(ctx, enrolmentID, owner.UserID); err != nil {
			t.Fatalf("enable DDM for %q: %v", channelID, err)
		}
		request := declarative.Request{
			SignerCertificateDER: seedCanonicalStatusSigner(ctx, t, harness, channelID),
			EnrolmentID:          enrolmentID,
			Channel:              mdmboundary.EnrolmentChannel{NormalisedID: channelID, DeviceChannelID: channelID, Type: "device"},
			Endpoint:             "status",
			Data:                 []byte(report),
		}
		if _, err := engine.Serve(ctx, request); err != nil {
			t.Fatalf("ingest DDM status for %q: %v", channelID, err)
		}
		return enrolmentID
	}
	validEnrolment := ingest("dashboard-valid-declarations", `{"Errors":[],"StatusItems":{"management.declarations":{"activations":[{"identifier":"test.valid","valid":"valid"}],"configurations":[{"identifier":"test.invalid","valid":"invalid"}]}}}`)
	var invalidObservedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT observed_at FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, validEnrolment).Scan(&invalidObservedAt); err != nil {
		t.Fatalf("read valid declaration fact observation: %v", err)
	}
	// The legacy status projection stores this raw known item. Keeping every declaration
	// category malformed exercises the object-preserving JSONB concatenation path too.
	malformedEnrolment := ingest("dashboard-malformed-declarations", `{"Errors":[],"StatusItems":{"management.declarations":{"activations":{},"configurations":{},"assets":{},"management":{}}}}`)
	var malformedObject bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT jsonb_typeof(value->'configurations')='object' FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, malformedEnrolment).Scan(&malformedObject); err != nil || !malformedObject {
		t.Fatalf("malformed declaration category persisted as object=%t err=%v", malformedObject, err)
	}

	dashboard, err := service.Dashboard(ctx, owner)
	if err != nil {
		t.Fatalf("Dashboard() with an ingested malformed category: %v", err)
	}
	if dashboard.MDMDeclarations == nil || dashboard.MDMDeclarations.Invalid != 1 || dashboard.MDMDeclarations.FirstIdentifier == nil || *dashboard.MDMDeclarations.FirstIdentifier != "test.invalid" || dashboard.MDMDeclarations.ObservedAt == nil || !dashboard.MDMDeclarations.ObservedAt.Equal(invalidObservedAt) {
		t.Fatalf("malformed category changed known declaration health: %+v", dashboard.MDMDeclarations)
	}
	if dashboard.MDMPushExpiry == nil || !dashboard.MDMPushExpiry.ExpiresAt.Equal(expiry) {
		t.Fatalf("fresh push-certificate health was lost: %+v", dashboard.MDMPushExpiry)
	}
	if dashboard.Liveness == nil {
		t.Fatal("persisted endpoint liveness tile was lost")
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, validEnrolment); err != nil {
		t.Fatalf("remove known declaration report for unknown-only check: %v", err)
	}
	unknownOnly, err := service.Dashboard(ctx, owner)
	if err != nil {
		t.Fatalf("Dashboard() with only a malformed declaration category: %v", err)
	}
	if unknownOnly.MDMDeclarations != nil {
		t.Fatalf("malformed-only declarations became a known health result: %+v", unknownOnly.MDMDeclarations)
	}
	if unknownOnly.MDMPushExpiry == nil || !unknownOnly.MDMPushExpiry.ExpiresAt.Equal(expiry) || unknownOnly.Liveness == nil {
		t.Fatalf("other health tiles were lost with malformed declarations: push=%+v liveness=%+v", unknownOnly.MDMPushExpiry, unknownOnly.Liveness)
	}
}

func TestDashboardUsesRecordedPushExpiryAndInvalidDeclarationReport(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	before, err := service.Dashboard(ctx, owner)
	if err != nil || before.MDMPushExpiry != nil || before.MDMDeclarations != nil {
		t.Fatalf("missing MDM observations = %#v, %v", before, err)
	}
	expiry := time.Now().UTC().Add(45 * 24 * time.Hour).Truncate(time.Second)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_instance_credentials (credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint) VALUES ('push-certificate','test-reference','test-version','test-topic',$1,'test-account')`, expiry); err != nil {
		t.Fatal(err)
	}
	enrolment := uuid.New()
	report := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES ('dashboard-mdm-device',gen_random_uuid())`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES ($1,'dashboard-mdm-device','dashboard-mdm-device','device',true,1,'topic','magic','aa')`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{}'::jsonb,decode(repeat('ab',32),'hex'),(SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2))`, report, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at) VALUES ($1,$2,clock_timestamp())`, enrolment, report); err != nil {
		t.Fatal(err)
	}
	oldFailureAt := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.declarations','management.declarations','{"configurations":[{"identifier":"test.invalid","valid":"invalid"},{"identifier":"test.invalid-two","valid":"invalid"}]}'::jsonb,$3,$2)`, enrolment, report, oldFailureAt); err != nil {
		t.Fatal(err)
	}
	after, err := service.Dashboard(ctx, owner)
	if err != nil || after.MDMPushExpiry == nil || !after.MDMPushExpiry.ExpiresAt.Equal(expiry) || after.MDMDeclarations == nil || after.MDMDeclarations.Invalid != 2 || after.MDMDeclarations.ObservedAt == nil || after.MDMDeclarations.FirstIdentifier == nil || *after.MDMDeclarations.FirstIdentifier != "test.invalid" {
		t.Fatalf("recorded MDM health = push=%+v declarations=%+v, %v", after.MDMPushExpiry, after.MDMDeclarations, err)
	}
	invalidObservedAt := *after.MDMDeclarations.ObservedAt
	if !invalidObservedAt.Equal(oldFailureAt) {
		t.Fatalf("failure observation = %s, want contributing fact %s", invalidObservedAt, oldFailureAt)
	}
	// Incremental reports on this enrolment can advance its ingest cursor
	// without replacing the retained declaration failure.
	unrelatedReport := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{}'::jsonb,decode(repeat('ef',32),'hex'),(SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2))`, unrelatedReport, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_declaration_status_ingest SET last_report_id=$2,last_report_at=clock_timestamp() WHERE enrolment_id=$1`, enrolment, unrelatedReport); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.other','management.other','{"status":"valid"}'::jsonb,clock_timestamp(),$2)`, enrolment, unrelatedReport); err != nil {
		t.Fatal(err)
	}
	withUnrelatedUpdate, err := service.Dashboard(ctx, owner)
	if err != nil || withUnrelatedUpdate.MDMDeclarations == nil || withUnrelatedUpdate.MDMDeclarations.Invalid != 2 || withUnrelatedUpdate.MDMDeclarations.ObservedAt == nil || !withUnrelatedUpdate.MDMDeclarations.ObservedAt.Equal(oldFailureAt) {
		t.Fatalf("same-enrolment unrelated update changed failure freshness: %+v, %v", withUnrelatedUpdate.MDMDeclarations, err)
	}
	validEnrolment, validReport := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES ('dashboard-valid-device',gen_random_uuid())`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES ($1,'dashboard-valid-device','dashboard-valid-device','device',true,1,'topic','magic','aa')`, validEnrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{}'::jsonb,decode(repeat('cd',32),'hex'),(SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2))`, validReport, validEnrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at) VALUES ($1,$2,clock_timestamp())`, validEnrolment, validReport); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.declarations','management.declarations','{"configurations":[{"identifier":"test.valid","valid":"valid"}]}'::jsonb,clock_timestamp(),$2)`, validEnrolment, validReport); err != nil {
		t.Fatal(err)
	}
	withNewerValid, err := service.Dashboard(ctx, owner)
	if err != nil || withNewerValid.MDMDeclarations == nil || withNewerValid.MDMDeclarations.Invalid != 2 || withNewerValid.MDMDeclarations.ObservedAt == nil || !withNewerValid.MDMDeclarations.ObservedAt.Equal(invalidObservedAt) {
		t.Fatalf("newer valid report changed failure freshness: %+v, %v", withNewerValid.MDMDeclarations, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	inactive, err := service.Dashboard(ctx, owner)
	if err != nil || inactive.MDMDeclarations == nil || inactive.MDMDeclarations.Invalid != 0 || inactive.MDMDeclarations.FirstIdentifier != nil || inactive.MDMDeclarations.FirstInvalid != nil {
		t.Fatalf("inactive enrolment counted: %+v, %v", inactive.MDMDeclarations, err)
	}
}

// After a wipe and re-enrolment the device's earlier-generation declaration
// report is unknown to the dashboard rollup: it neither counts as a failure nor
// supplies a failure identifier or freshness.
func TestDashboardIgnoresDeclarationReportFromEarlierAuthenticationGeneration(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	enrolment := uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES ('dashboard-reenrol-device',gen_random_uuid())`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES ($1,'dashboard-reenrol-device','dashboard-reenrol-device','device',true,1,'topic','magic','aa')`, enrolment)
	report := func(digest string) {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{}'::jsonb,decode(repeat($3,32),'hex'),(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id='dashboard-reenrol-device'))`, id, enrolment, digest)
		exec(`INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at) VALUES ($1,$2,clock_timestamp()) ON CONFLICT (enrolment_id) DO UPDATE SET last_report_id=EXCLUDED.last_report_id`, enrolment, id)
		exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrolment)
		exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.declarations','management.declarations','{"configurations":[{"identifier":"test.invalid","valid":"invalid"}]}'::jsonb,clock_timestamp(),$2)`, enrolment, id)
	}
	report("aa")
	current, err := service.Dashboard(ctx, owner)
	if err != nil || current.MDMDeclarations == nil || current.MDMDeclarations.Invalid != 1 || current.MDMDeclarations.FirstIdentifier == nil || *current.MDMDeclarations.FirstIdentifier != "test.invalid" {
		t.Fatalf("current-generation failure = %+v, %v", current.MDMDeclarations, err)
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='dashboard-reenrol-device'`)
	stale, err := service.Dashboard(ctx, owner)
	if err != nil || stale.MDMDeclarations != nil {
		t.Fatalf("earlier-generation report still rolled up: %+v, %v", stale.MDMDeclarations, err)
	}
	report("bb")
	renewed, err := service.Dashboard(ctx, owner)
	if err != nil || renewed.MDMDeclarations == nil || renewed.MDMDeclarations.Invalid != 1 {
		t.Fatalf("new-generation report not rolled up: %+v, %v", renewed.MDMDeclarations, err)
	}
}

func TestDashboardDistinguishesLinuxOnlyFromEmptyAndMixedFleets(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, h, 10)
	check := func(stage string, want bool) {
		t.Helper()
		result, err := service.Dashboard(ctx, owner)
		if err != nil || result.Liveness == nil {
			t.Fatalf("%s: missing liveness: %v", stage, err)
		}
		raw, err := json.Marshal(result.Liveness)
		if err != nil {
			t.Fatal(err)
		}
		var tile struct {
			LinuxOnly bool `json:"linuxOnly"`
		}
		if err := json.Unmarshal(raw, &tile); err != nil || tile.LinuxOnly != want {
			t.Fatalf("%s: linuxOnly=%v, want %v: %v", stage, tile.LinuxOnly, want, err)
		}
	}
	check("empty", false)
	seedOwnerReadDeviceWithPlatform(ctx, t, h, owner.UserID, "Build", "lab", "linux", time.Now().UTC())
	check("Linux before its first report", true)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,authentication_generation)
 VALUES('tablet','ios','iPad','iPadOS',gen_random_uuid());
 INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,last_seen_at,enabled,token_update_tally,topic,push_magic,token_hex)
 VALUES(gen_random_uuid(),'tablet','tablet','device',now(),true,1,'topic','magic','aa')`); err != nil {
		t.Fatal(err)
	}
	check("Linux and MDM", false)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET checked_out=true WHERE device_channel_id='tablet'`); err != nil {
		t.Fatal(err)
	}
	check("Apple device checked out", true)
	seedOwnerReadDevice(ctx, t, h, owner.UserID, "Studio", "lab", time.Now().UTC())
	check("mixed agents", false)
}
