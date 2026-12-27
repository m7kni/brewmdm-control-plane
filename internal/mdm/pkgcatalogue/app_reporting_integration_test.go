package pkgcatalogue_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	reportingOrigin  = "https://reporting-device.example.test"
	reportingScope   = "/agent/v1/app-reporting/scope"
	reportingPending = "/agent/v1/app-reporting/pending-app"
	reportingPatcher = "/agent/v1/app-reporting/patcher-progress"
)

type appReportingReady struct{}

func (appReportingReady) Ready(context.Context) error { return nil }

func (f deliveryFixture) appReportingRouter(t *testing.T, agentOrigin string) http.Handler {
	t.Helper()
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "fixture", Ready: appReportingReady{},
		AgentAppReporting: &httpapi.AgentAppReportingRoutesConfig{Service: f.service, Authority: httpapi.NewAgentSessionAuthorizer(f.h.ApplicationPool())},
	})
	if err != nil {
		t.Fatal(err)
	}
	gated, err := httpapi.ComposeDeviceHostGate(router, reportingOrigin, agentOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return gated
}

func sendAppReporting(t *testing.T, router http.Handler, device uuid.UUID, path string, raw []byte, status int, readers ...string) *httptest.ResponseRecorder {
	t.Helper()
	method := http.MethodPost
	if raw == nil {
		method = http.MethodGet
	}
	req := httptest.NewRequestWithContext(t.Context(), method, reportingOrigin+path, bytes.NewReader(raw))
	for _, reader := range readers {
		req.Header.Add("BrewMDM-Definition-Reader", reader)
	}
	if device != uuid.Nil {
		secret := selfServiceFixtureSecret(device)
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(secret[:]))
	}
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	if response.Code != status {
		t.Fatalf("%s %s: got %d %s, want %d", method, path, response.Code, response.Body, status)
	}
	return response
}

// Decode the producer's response as a client would, independently of the
// service's Go type and JSON tags. The same scopes feed both receipt families.
type reportingClientScope struct {
	Title                  string    `json:"title"`
	DeadlineAt             int64     `json:"deadlineAt"`
	ScopeID                uuid.UUID `json:"scopeId"`
	ItemID                 uuid.UUID `json:"itemId"`
	Kind                   string    `json:"kind"`
	BundleIdentifier       string    `json:"bundleIdentifier"`
	TargetVersion          string    `json:"targetVersion"`
	ExpectedPatcherRelease string    `json:"expectedPatcherRelease"`
	PatcherLabel           string    `json:"patcherLabel"`
	IssuedAt               int64     `json:"issuedAt"`
}

func getAppScopes(t *testing.T, router http.Handler, device uuid.UUID, want int) []reportingClientScope {
	t.Helper()
	response := sendAppReporting(t, router, device, reportingScope, nil, http.StatusOK)
	var page struct {
		ProtocolVersion uint64                 `json:"protocolVersion"`
		Scopes          []reportingClientScope `json:"scopes"`
		NextAfter       json.RawMessage        `json:"nextAfter"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Scopes == nil || len(page.Scopes) != want || string(page.NextAfter) != "null" ||
		page.ProtocolVersion != appobservation.AppObservationReceiptsV1FormatVersion || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("want %d scopes and no continuation: %s (%v)", want, response.Body, err)
	}
	return page.Scopes
}

// reportingClientReceipt exercises the consumer wire shape without reusing
// the ingester's Go receipt types. This is a fixture client, not the Mac agent.
func reportingClientReceipt(t *testing.T, scope reportingClientScope, sampled uint64, fact string) []byte {
	t.Helper()
	evidence := map[string]any{"result": "observed", "observedAt": sampled}
	body := map[string]any{"protocolVersion": 1, "scopeId": scope.ScopeID.String(), "bundleIdentifier": scope.BundleIdentifier,
		"sampledAt": sampled, "evidence": evidence}
	switch scope.Kind {
	case "pending-app":
		body["schemaId"], evidence["runningState"] = "urn:brewmdm:protocol:pending-app-receipt:v1", fact
	case "patcher-progress":
		body["schemaId"], evidence["stage"] = "urn:brewmdm:protocol:patcher-progress-receipt:v1", fact
		body["expectedPatcherRelease"] = scope.ExpectedPatcherRelease
	default:
		t.Fatalf("unknown scope kind: %q", scope.Kind)
	}
	return appReportJSON(t, body)
}

func appReportJSON(t *testing.T, receipt any) []byte {
	t.Helper()
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func (f deliveryFixture) reportingSecond(t *testing.T, scope uuid.UUID) uint64 {
	t.Helper()
	// Put the publication before both sample times so ordering tests need no sleep.
	f.exec(t, `UPDATE mdm_app_reporting SET issued_at=clock_timestamp()-interval '1 minute' WHERE scope_id=$1`, scope)
	var now int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&now); err != nil || now < 2 {
		t.Fatalf("fixture clock = %d, err %v", now, err)
	}
	return uint64(now) // #nosec G115 -- fixture refuses a non-positive clock.
}

func (f deliveryFixture) appReportingRead(t *testing.T) pkgcatalogue.AppReportingEvidence {
	t.Helper()
	status, err := f.service.ReadAssignmentStatus(f.ctx, f.auditor, f.item, "")
	if err != nil || len(status.Targets) != 1 || status.Targets[0].AppReporting == nil {
		t.Fatalf("authorised reporting status %+v, %v", status, err)
	}
	return *status.Targets[0].AppReporting
}

func TestAppReportingMountedPendingScopeAndInventory(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e, excludedEnrolment := f.mac(t, 8191), f.mac(t, 8191)
	_, mac := f.silentMac(t, e)
	_, excluded := f.silentMac(t, excludedEnrolment)
	group := f.groupOf(t, e)
	assignment := assign(t, f, "group", group, pkgcatalogue.PolicyFixed, f.first.ID)
	router := f.appReportingRouter(t, reportingOrigin)
	sendAppReporting(t, f.appReportingRouter(t, ""), mac, reportingScope, nil, http.StatusNotFound)
	sendAppReporting(t, router, uuid.Nil, reportingScope, nil, http.StatusUnauthorized)
	sendAppReporting(t, router, uuid.Nil, reportingPending, []byte("{"), http.StatusUnauthorized)
	sendAppReporting(t, router, mac, reportingScope+"?after=bad", nil, http.StatusBadRequest)
	getAppScopes(t, router, excluded, 0)
	current := getAppScopes(t, router, mac, 1)[0]
	if again := getAppScopes(t, router, mac, 1)[0]; current != again || current.ScopeID == uuid.Nil || current.Kind != pkgcatalogue.ReportPendingApp ||
		current.ItemID != f.item || current.BundleIdentifier != toolItem.TargetBundleIdentifier || current.TargetVersion != f.first.TargetVersion || current.IssuedAt <= 0 || current.ExpectedPatcherRelease != "" || current.PatcherLabel != "" {
		t.Fatalf("unstable or misbound scope: %+v then %+v", current, again)
	}
	sampled := f.reportingSecond(t, current.ScopeID)
	running := appobservation.PendingAppRunningStateV1Running
	body := appobservation.PendingAppReceiptV1{SchemaID: appobservation.PendingAppReceiptSchemaIDV1, ProtocolVersion: appobservation.AppObservationReceiptsV1FormatVersion,
		ScopeID: current.ScopeID.String(), BundleIdentifier: current.BundleIdentifier, SampledAt: sampled,
		Evidence: appobservation.PendingAppEvidenceV1{Result: appobservation.AppObservationResultV1Observed, ObservedAt: &sampled, RunningState: &running},
	}
	raw := reportingClientReceipt(t, current, sampled, string(running))
	sendAppReporting(t, router, excluded, reportingPending, raw, http.StatusConflict)
	sendAppReporting(t, router, mac, reportingPatcher, raw, http.StatusBadRequest)
	sendAppReporting(t, router, mac, reportingPending, bytes.Repeat([]byte{' '}, int(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes)+1), http.StatusBadRequest)
	if before := f.appReportingRead(t); before.Result != "unknown" || before.Fact != nil || before.InstalledInventory.State != "unknown" {
		t.Fatalf("empty evidence was not unknown: %+v", before)
	}
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusNoContent)
	var xmin string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT xmin::text FROM mdm_app_reporting WHERE scope_id=$1`, current.ScopeID).Scan(&xmin); err != nil {
		t.Fatal(err)
	}
	sendAppReporting(t, router, mac, reportingPending, append([]byte(" \n"), raw...), http.StatusNoContent)
	closed, older := appobservation.PendingAppRunningStateV1NotRunning, sampled-1
	late := body
	late.SampledAt, late.Evidence.ObservedAt, late.Evidence.RunningState = older, &older, &closed
	sendAppReporting(t, router, mac, reportingPending, appReportJSON(t, late), http.StatusNoContent)
	wrong := body
	wrong.ScopeID = uuid.NewString()
	sendAppReporting(t, router, mac, reportingPending, appReportJSON(t, wrong), http.StatusConflict)
	wrong = body
	wrong.BundleIdentifier = "com.example.unrelated"
	sendAppReporting(t, router, mac, reportingPending, appReportJSON(t, wrong), http.StatusConflict)
	future := sampled + protocol.DeviceFactsV1MaximumFutureSkewSeconds + uint64(time.Hour/time.Second)
	wrong = body
	wrong.SampledAt, wrong.Evidence.ObservedAt = future, &future
	sendAppReporting(t, router, mac, reportingPending, appReportJSON(t, wrong), http.StatusBadRequest)
	if n := f.count(t, `SELECT count(*) FROM mdm_app_reporting WHERE enrolment_id=$1 AND xmin::text=$2`, e, xmin); n != 1 {
		t.Fatalf("exact retry, older sample or denial replaced the one stored sample: unchanged rows=%d", n)
	}
	wantSampled := int64(sampled) // #nosec G115 -- the sample came from a positive signed database timestamp.
	if got := f.appReportingRead(t); got.Result != "observed" || got.Fact == nil || *got.Fact != string(running) || got.SampledAt == nil ||
		got.SampledAt.Unix() != wantSampled || got.InstalledInventory.State != "unknown" || got.InstalledInventory.Version != nil {
		t.Fatalf("process sample changed or impersonated inventory: %+v", got)
	}
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps(tool("1.1.0")))
	if got := f.appReportingRead(t); got.InstalledInventory.State != "reported" || got.InstalledInventory.Version == nil || *got.InstalledInventory.Version != "1.1.0" || got.Fact == nil || *got.Fact != string(running) {
		t.Fatalf("independent installed version not reported alongside the process sample: %+v", got)
	}
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f.ageStandingInventory(t, e, limits.InventoryFreshness+time.Minute)
	if got := f.appReportingRead(t); got.InstalledInventory.State != "unknown" || got.InstalledInventory.Version != nil || got.Fact == nil || *got.Fact != string(running) {
		t.Fatalf("stale installed inventory leaked or altered the process sample: %+v", got)
	}
	f.exec(t, `UPDATE mdm_app_reporting SET sampled_at=sampled_at-interval '1 day',observed_at=observed_at-interval '1 day' WHERE scope_id=$1`, current.ScopeID)
	if got := f.appReportingRead(t); got.Result != "unknown" || got.Fact != nil || got.SampledAt != nil {
		t.Fatalf("expired process sample remained current: %+v", got)
	}
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusNoContent)
	tied := body
	tied.Evidence.RunningState = &closed
	sendAppReporting(t, router, mac, reportingPending, appReportJSON(t, tied), http.StatusNoContent)
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusNoContent)
	if got := f.appReportingRead(t); got.Result != "unknown" || got.Fact != nil {
		t.Fatalf("same-second conflicting samples became last-writer-wins: %+v", got)
	}
	f.exec(t, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
 SELECT group_id,v.revision,name_snapshot,membership_digest,created_by_user_id,clock_timestamp(),v.revision-1 FROM device_group_revisions
 CROSS JOIN (VALUES (2),(3)) v(revision) WHERE group_id=$1 AND device_group_revisions.revision=1`, group)
	f.exec(t, `UPDATE device_group_enrolment_membership_spans SET removed_revision=2 WHERE group_id=$1`, group)
	f.exec(t, `UPDATE device_groups SET current_revision=2 WHERE id=$1`, group)
	getAppScopes(t, router, mac, 0)
	f.exec(t, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES ($1,3,$2)`, group, e)
	f.exec(t, `UPDATE device_groups SET current_revision=3 WHERE id=$1`, group)
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusConflict)
	membershipScope := getAppScopes(t, router, mac, 1)[0]
	if membershipScope.ScopeID == current.ScopeID {
		t.Fatal("returning to the assigned group reused the excluded scope")
	}
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
	body.ScopeID = membershipScope.ScopeID.String()
	sendAppReporting(t, router, mac, reportingPending, appReportJSON(t, body), http.StatusConflict)
	newScope := getAppScopes(t, router, mac, 1)[0]
	if newScope.ScopeID == membershipScope.ScopeID {
		t.Fatal("new authentication generation reused the old scope")
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
		t.Fatal(err)
	}
	body.ScopeID = newScope.ScopeID.String()
	sendAppReporting(t, router, mac, reportingPending, appReportJSON(t, body), http.StatusConflict)
	getAppScopes(t, router, mac, 0)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	rejoined := getAppScopes(t, router, mac, 1)[0]
	if rejoined.ScopeID == newScope.ScopeID || rejoined.ScopeID == current.ScopeID {
		t.Fatal("new assignment reused a withdrawn scope")
	}
	if got := f.appReportingRead(t); got.Result != "unknown" || got.Fact != nil {
		t.Fatalf("a past scope's sample survived reassignment: %+v", got)
	}
	retired := reportingClientReceipt(t, rejoined, f.reportingSecond(t, rejoined.ScopeID), string(running))
	// Keep the agent session, assignment and token fields intact. This
	// isolates the reporting guard for a terminal channel marker from the
	// ordinary checked-out/disabled eligibility checks.
	f.exec(t, `WITH retirement AS (
 INSERT INTO mdm_enrolment_retirement_receipts(id, idempotency_digest, actor_user_id, request_fingerprint, target_enrolment_id,
 device_channel_id, retired_at, enrolment_count, identity_count, lineage_count, parked_command_count)
 SELECT gen_random_uuid(),sha256(uuid_send(id)),$2,sha256(uuid_send(id)),id,device_channel_id,clock_timestamp(),1,1,1,0
 FROM mdm_enrolments WHERE id=$1 RETURNING id,device_channel_id,retired_at)
 INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at)
 SELECT device_channel_id,id,retired_at FROM retirement`, e, f.owner.UserID)
	getAppScopes(t, router, mac, 0)
	sendAppReporting(t, router, mac, reportingPending, retired, http.StatusConflict)
	if n := f.count(t, `SELECT count(*) FROM mdm_app_reporting WHERE scope_id=$1 AND sampled_at IS NULL`, rejoined.ScopeID); n != 1 {
		t.Fatal("a retired enrolment changed the current reporting sample")
	}
}

func TestAppReportingMountedScopeSurvivesCorrelationRefresh(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	_, mac := f.silentMac(t, e)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	router := f.appReportingRouter(t, reportingOrigin)

	var channel string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	const serial = "SYNTHETIC-REPORTING"
	f.exec(t, `UPDATE mdm_devices SET serial_number=$2, model_identifier='Mac15,6', operating_system='macOS', os_version='26.0' WHERE device_channel_id=$1`, channel, serial)
	const facts = `{"hardware":{"serialNumber":"` + serial + `","modelIdentifier":"Mac15,6"},"operatingSystem":{"name":"macOS","version":"26.0"}}`
	f.exec(t, `WITH observation AS (
 INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
 VALUES(gen_random_uuid(),$1,statement_timestamp(),statement_timestamp(),sha256(convert_to($2::text,'UTF8')),$2::text::jsonb)
 RETURNING id,device_id,collected_at,accepted_at)
 INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)
 SELECT device_id,id,collected_at,accepted_at FROM observation`, mac, facts)
	reconciler, err := deviceread.NewServiceWithUserEnrolment(f.h.ApplicationPool(), deviceread.ProfileIdentity{
		Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString(),
	}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reconciler.ResolveCorrelation(f.ctx, f.owner, channel, &mac, "reporting-fixture-bind"); err != nil || got.Status != "verified" {
		t.Fatalf("bind fixture correlation: %+v, %v", got, err)
	}
	// Separate the observation clock from the next pass without sleeping.
	f.exec(t, `UPDATE mdm_agent_device_correlations SET evaluated_at=clock_timestamp()-interval '1 minute' WHERE device_channel_id=$1`, channel)
	readCorrelation := func() (string, time.Time) {
		t.Helper()
		var status string
		var evaluated time.Time
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT status,evaluated_at FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&status, &evaluated); err != nil {
			t.Fatal(err)
		}
		return status, evaluated
	}
	reconcile := func() {
		t.Helper()
		if err := reconciler.Reconcile(f.ctx); err != nil {
			t.Fatalf("reconcile fixture correlation: %v", err)
		}
	}
	_, evaluated := readCorrelation()
	current := getAppScopes(t, router, mac, 1)[0]
	var sampled int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&sampled); err != nil || sampled <= 0 {
		t.Fatalf("fixture clock = %d, err %v", sampled, err)
	}
	const state = "running"
	raw := reportingClientReceipt(t, current, uint64(sampled), state) // #nosec G115 -- fixture refuses a non-positive clock.
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusNoContent)
	assertSample := func(phase string) {
		t.Helper()
		if got := f.appReportingRead(t); got.Result != "observed" || got.Fact == nil || *got.Fact != state ||
			got.SampledAt == nil || got.ObservedAt == nil || got.SampledAt.Unix() != sampled || got.ObservedAt.Unix() != sampled {
			t.Fatalf("%s: expected the original reporting sample, got %+v", phase, got)
		}
	}
	assertSample("before correlation refresh")
	reconcile()
	if status, at := readCorrelation(); status != "verified" || !at.After(evaluated) {
		t.Fatalf("unchanged binding was not freshly verified: %s at %s (previously %s)", status, at, evaluated)
	}
	assertSample("after unchanged correlation refresh")
	if got := getAppScopes(t, router, mac, 1)[0]; got != current {
		t.Fatalf("unchanged correlation refresh replaced the issued scope: got %+v, want %+v", got, current)
	}
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusNoContent)
	assertSample("after receipt retry")

	// The same operator binding can verify again after loss of the tuple.
	// No new manual resolution, assignment, enrolment or MDM generation is made.
	f.exec(t, `UPDATE mdm_devices SET serial_number=NULL WHERE device_channel_id=$1`, channel)
	reconcile()
	getAppScopes(t, router, mac, 0)
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusConflict)
	f.exec(t, `UPDATE mdm_devices SET serial_number=$2 WHERE device_channel_id=$1`, channel, serial)
	reconcile()
	if status, _ := readCorrelation(); status != "verified" {
		t.Fatalf("same binding was not re-verified: %s", status)
	}
	if got := f.appReportingRead(t); got.Result != "unknown" || got.Fact != nil || got.SampledAt != nil {
		t.Fatalf("a sample from the revoked correlation resurfaced: %+v", got)
	}
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusConflict)
	if got := getAppScopes(t, router, mac, 1)[0]; got.ScopeID == current.ScopeID {
		t.Fatal("re-verification reused the revoked scope")
	}
}

func TestAppReportingMountedSupersededEnrolmentGetsNoScope(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e, other := f.mac(t, 8191), f.mac(t, 8191)
	_, mac := f.silentMac(t, e)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	router := f.appReportingRouter(t, reportingOrigin)
	current := getAppScopes(t, router, mac, 1)[0]
	raw := reportingClientReceipt(t, current, f.reportingSecond(t, current.ScopeID), string(appobservation.PendingAppRunningStateV1Running))
	// A second channel now claims the same agent device, so the first is superseded.
	var channel string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, other).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),$1,$2,'high','high','{}'::jsonb,sha256(uuid_send($2)),clock_timestamp())`, channel, mac)
	getAppScopes(t, router, mac, 0)
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusConflict)
	if n := f.count(t, `SELECT count(*) FROM mdm_app_reporting WHERE scope_id=$1 AND sampled_at IS NULL`, current.ScopeID); n != 1 {
		t.Fatal("a superseded enrolment changed the current reporting sample")
	}
}

// A Mac clock a little ahead of the server is ordinary. Its progress is taken,
// and dated when it arrived so that nothing is recorded in the future.
func TestAppReportingTakesProgressFromAMacClockSlightlyAhead(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	_, mac := f.silentMac(t, e)
	router := f.appReportingRouter(t, reportingOrigin)
	grant := pkgcatalogue.PatcherReportingGrant{ItemID: f.item, Epoch: uuid.New(), BundleIdentifier: toolItem.TargetBundleIdentifier,
		Release: "1.2.0", Label: "example-tool", TargetVersion: "1.3.0"}
	f.service.SetPatcherReportingAuthority(func(context.Context, pgx.Tx, uuid.UUID, uuid.UUID) ([]pkgcatalogue.PatcherReportingGrant, error) {
		return []pkgcatalogue.PatcherReportingGrant{grant}, nil
	})
	current := getAppScopes(t, router, mac, 1)[0]
	ahead := f.reportingSecond(t, current.ScopeID) + protocol.DeviceFactsV1MaximumFutureSkewSeconds/2
	raw := reportingClientReceipt(t, current, ahead, string(appobservation.PatcherProgressStageV1Attempted))
	sendAppReporting(t, router, mac, reportingPatcher, raw, http.StatusNoContent)
	var xmin string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT xmin::text FROM mdm_app_reporting WHERE scope_id=$1
 AND fact='attempted' AND sampled_at<=clock_timestamp() AND observed_at<=sampled_at`, current.ScopeID).Scan(&xmin); err != nil {
		t.Fatalf("the sample was not stored as of its arrival: %v", err)
	}
	sendAppReporting(t, router, mac, reportingPatcher, raw, http.StatusNoContent)
	if n := f.count(t, `SELECT count(*) FROM mdm_app_reporting WHERE scope_id=$1 AND xmin::text=$2`, current.ScopeID, xmin); n != 1 {
		t.Fatal("an exact retry rewrote the sample")
	}
	later := reportingClientReceipt(t, current, ahead+1, string(appobservation.PatcherProgressStageV1Failed))
	sendAppReporting(t, router, mac, reportingPatcher, later, http.StatusNoContent)
	if n := f.count(t, `SELECT count(*) FROM mdm_app_reporting WHERE scope_id=$1 AND fact='failed' AND sampled_at<=clock_timestamp()`, current.ScopeID); n != 1 {
		t.Fatal("a later sample did not replace the earlier one")
	}
}

func TestAppReportingMountedPatcherNeedsExactRolloutGrant(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	_, mac := f.silentMac(t, e)
	router := f.appReportingRouter(t, reportingOrigin)
	getAppScopes(t, router, mac, 0)
	grant := pkgcatalogue.PatcherReportingGrant{ItemID: f.item, Epoch: uuid.New(), BundleIdentifier: toolItem.TargetBundleIdentifier,
		Release: "1.2.0", Label: "example-tool", TargetVersion: "1.3.0"}
	// Synthetic rollout input only. Publishing settings is not a product grant.
	f.service.SetPatcherReportingAuthority(func(_ context.Context, _ pgx.Tx, received, generation uuid.UUID) ([]pkgcatalogue.PatcherReportingGrant, error) {
		if received == e && generation != uuid.Nil && grant.Epoch != uuid.Nil {
			return []pkgcatalogue.PatcherReportingGrant{grant}, nil
		}
		return nil, nil
	})
	current := getAppScopes(t, router, mac, 1)[0]
	if current.Kind != pkgcatalogue.ReportPatcher || current.PatcherLabel != grant.Label || current.ExpectedPatcherRelease != grant.Release {
		t.Fatalf("unexpected patcher binding: %+v", current)
	}
	sampled, stage := f.reportingSecond(t, current.ScopeID), appobservation.PatcherProgressStageV1Attempted
	body := appobservation.PatcherProgressReceiptV1{SchemaID: appobservation.PatcherProgressReceiptSchemaIDV1, ProtocolVersion: appobservation.AppObservationReceiptsV1FormatVersion,
		ScopeID: current.ScopeID.String(), BundleIdentifier: current.BundleIdentifier, ExpectedPatcherRelease: grant.Release, SampledAt: sampled,
		Evidence: appobservation.PatcherProgressEvidenceV1{Result: appobservation.AppObservationResultV1Observed, ObservedAt: &sampled, Stage: &stage},
	}
	raw := reportingClientReceipt(t, current, sampled, string(stage))
	sendAppReporting(t, router, mac, reportingPending, raw, http.StatusBadRequest)
	sendAppReporting(t, router, mac, reportingPatcher, raw, http.StatusNoContent)
	var xmin string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT xmin::text FROM mdm_app_reporting WHERE scope_id=$1`, current.ScopeID).Scan(&xmin); err != nil {
		t.Fatal(err)
	}
	sendAppReporting(t, router, mac, reportingPatcher, raw, http.StatusNoContent)
	stale, oldAt := body, sampled-1
	stale.Evidence = appobservation.PatcherProgressEvidenceV1{Result: appobservation.AppObservationResultV1Stale, ObservedAt: &oldAt}
	sendAppReporting(t, router, mac, reportingPatcher, appReportJSON(t, stale), http.StatusNoContent)
	stale.Evidence = appobservation.PatcherProgressEvidenceV1{Result: appobservation.AppObservationResultV1Observed, ObservedAt: &oldAt}
	failed := appobservation.PatcherProgressStageV1Failed
	stale.Evidence.Stage = &failed
	sendAppReporting(t, router, mac, reportingPatcher, appReportJSON(t, stale), http.StatusNoContent)
	if n := f.count(t, `SELECT count(*) FROM mdm_app_reporting WHERE scope_id=$1 AND fact='attempted' AND xmin::text=$2`, current.ScopeID, xmin); n != 1 {
		t.Fatal("a retry, stale marker or older event replaced the fresh patcher sample")
	}
	f.exec(t, `UPDATE mdm_app_reporting SET issued_at=clock_timestamp()-interval '3 hours' WHERE scope_id=$1`, current.ScopeID)
	oldAt = sampled - uint64(2*time.Hour/time.Second)
	sendAppReporting(t, router, mac, reportingPatcher, appReportJSON(t, stale), http.StatusNoContent)
	wrong := body
	wrong.ExpectedPatcherRelease = "1.2.1"
	sendAppReporting(t, router, mac, reportingPatcher, appReportJSON(t, wrong), http.StatusConflict)
	grant.Release, grant.Epoch = wrong.ExpectedPatcherRelease, uuid.New()
	sendAppReporting(t, router, mac, reportingPatcher, raw, http.StatusConflict)
	if n := f.count(t, `SELECT count(*) FROM mdm_app_reporting WHERE scope_id=$1 AND fact='attempted'`, current.ScopeID); n != 1 {
		t.Fatalf("release denial changed stored progress: unchanged rows=%d", n)
	}
	changed := getAppScopes(t, router, mac, 1)[0]
	if changed.ScopeID == current.ScopeID || changed.ExpectedPatcherRelease != grant.Release {
		t.Fatalf("changed release did not change scope: %+v", changed)
	}
	grant.Epoch = uuid.Nil
	body.ScopeID, body.ExpectedPatcherRelease = changed.ScopeID.String(), changed.ExpectedPatcherRelease
	sendAppReporting(t, router, mac, reportingPatcher, appReportJSON(t, body), http.StatusConflict)
	getAppScopes(t, router, mac, 0)
	if n := f.count(t, `SELECT count(*) FROM mdm_catalogue_inventory_receipts WHERE enrolment_id=$1`, e); n != 0 {
		t.Fatalf("patcher progress wrote %d inventory receipts", n)
	}
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps(tool("1.1.0")))
	if n := f.count(t, `SELECT count(*) FROM mdm_catalogue_inventory_receipts WHERE enrolment_id=$1`, e); n != 1 {
		t.Fatalf("independent MDM answer wrote %d receipts, want 1", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_app_reporting WHERE scope_id=$1 AND sampled_at IS NULL AND fact IS NULL`, changed.ScopeID); n != 1 {
		t.Fatal("independent inventory populated progress for the withdrawn scope")
	}
}
