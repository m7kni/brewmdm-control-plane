package mdmcommandsuite

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestMDMRemoveManagementSignedLifecycle(t *testing.T) {
	t.Parallel()
	const device, topic = "remove-management-fixture", "com.apple.mgmt.test"
	const profileIdentifier = "app.brewmdm.enrollment"
	const request = `{"command":"RemoveManagement"}`
	h := startLedgerSchemaHarness(t)
	pool, ctx := h.ApplicationPool(), t.Context()
	actor, token, csrf := seedRemovalOIDCAdmin(t, h)
	signature, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier := settingsDeliveryVerifier{signature, enrol.NewPostgresIdentityStore(pool)}
	checkIn := checkin.NewPostgresService(pool, nil)
	checkIn.RequireIssuedIdentity()
	reads, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: profileIdentifier, UUID: uuid.NewString()}, 20)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{}, OIDCSessionAuthority: true,
		MDM: &httpapi.MDMRoutesConfig{
			CheckIn: checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkIn}),
			Connect: command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: command.NewPostgresQueue(pool).WithRequireIssuedIdentity(true)}),
			SCEP:    http.NotFoundHandler(),
		},
		MDMRemoteOperations: &httpapi.MDMRemoteOperationsRoutesConfig{Sessions: sessions, Service: remoteops.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMDevices:          &httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: reads, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	defer server.Close()
	first, _ := newSettingsDeliverySigner(t, h, server, 8191, nil)
	settingsDeliveryCheckin(t, first, device)
	ackSettingsDeliveryInventory(t, first, device, false)
	var id uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1 AND enabled`, device).Scan(&id); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/mdm/enrolments/" + id.String()
	post := func(body, key string, want int, redact ...string) []byte {
		t.Helper()
		r := remoteOperationRequest(token, csrf, body, key)
		r.URL.Path = path + "/remote-operations"
		for _, header := range redact {
			r.Header.Del(header)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("Remove management POST = %d, want %d: %s", w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	read := func(wantStatus string) string {
		t.Helper()
		r := ownerLogRequestWithCredentials(http.MethodGet, path, nil, token, csrf)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		var got struct {
			RemoveManagement struct{ Status, Reason string }
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || err != nil || got.RemoveManagement.Status != wantStatus {
			t.Fatalf("enrolment read = %d, remove management status=%q want=%q err=%v", w.Code, got.RemoveManagement.Status, wantStatus, err)
		}
		return got.RemoveManagement.Reason
	}
	set := func(sql string) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}

	key := uuid.NewString()
	set(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour'`)
	if body := post(request, key, http.StatusForbidden); !bytes.Contains(body, []byte(`"step-up-required"`)) {
		t.Fatalf("stale proof did not prompt for step-up: %s", body)
	}
	set(`UPDATE access_assignments SET role='operator'`)
	if body := post(request, key, http.StatusForbidden); bytes.Contains(body, []byte(`"step-up-required"`)) {
		t.Fatal("Operator was prompted for an action they cannot run")
	}
	set(`UPDATE sessions SET fresh_at=clock_timestamp()`)
	post(request, key, http.StatusForbidden)
	// Advance only this session's proof; the request still carries its original
	// cookie, CSRF and idempotency key, as the console's step-up replay does.
	set(`UPDATE access_assignments SET role='admin'; UPDATE sessions SET fresh_at=clock_timestamp()`)
	post(`{"command":"RemoveManagement","identifier":"com.example.other"}`, key, http.StatusBadRequest)
	post(request, key, http.StatusUnauthorized, "X-CSRF-Token")
	post(request, key, http.StatusBadRequest, "Idempotency-Key")
	set(`UPDATE mdm_enrolments SET ade=true`)
	post(request, key, http.StatusConflict) // No enrolled ADE definition to attest removability.
	if reason := read("not-requested"); !strings.Contains(reason, "removability is unknown") {
		t.Fatalf("unknown ADE profile reason=%q", reason)
	}
	set(`UPDATE mdm_enrolments SET ade=false`)

	assertRemoveManagementEffects(t, h, 0)
	// Fail the real append after enqueue. The non-transactional sequence proves
	// the trigger fired, rather than mistaking an earlier refusal for rollback.
	set(`CREATE SEQUENCE removal_audit_attempt; GRANT USAGE, SELECT ON SEQUENCE removal_audit_attempt TO brewmdm_app;
CREATE FUNCTION reject_removal_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
IF NEW.event_type='mdm.profile-removal.requested' THEN PERFORM nextval('removal_audit_attempt'); RAISE EXCEPTION 'fixture audit refusal'; END IF;
RETURN NEW; END $$; CREATE TRIGGER reject_removal_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION reject_removal_audit()`)
	post(request, key, http.StatusServiceUnavailable)
	var attempted bool
	if err := pool.QueryRow(ctx, `SELECT is_called FROM removal_audit_attempt`).Scan(&attempted); err != nil || !attempted {
		t.Fatalf("audit abort did not reach the append: %v", err)
	}
	assertRemoveManagementEffects(t, h, 0)
	set(`DROP TRIGGER reject_removal_audit ON audit_events`)
	accepted := post(request, key, http.StatusAccepted)
	var receipt struct{ EnrolmentID, CommandUUID, Command, State string }
	if err := json.Unmarshal(accepted, &receipt); err != nil || receipt.CommandUUID == "" || receipt.EnrolmentID != id.String() || receipt.Command != "RemoveManagement" || receipt.State != "queued" {
		t.Fatalf("queue receipt = %s: %v", accepted, err)
	}
	if replay := post(request, key, http.StatusAccepted); !bytes.Equal(accepted, replay) {
		t.Fatalf("same-key replay changed the receipt: %s", replay)
	}
	post(request, uuid.NewString(), http.StatusConflict)
	post(`{"command":"RestartDevice"}`, key, http.StatusConflict)
	read("queued") // No device poll or acknowledgement has happened.
	assertRemoveManagementEffects(t, h, 1)
	var effects int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile-removal.requested' AND subject_id=$1 AND data->>'commandUuid'=$2 AND data->>'payloadIdentifier'=$3 AND actor_user_id=$4 AND actor_device_id IS NULL`, id, receipt.CommandUUID, profileIdentifier, actor).Scan(&effects); err != nil || effects != 1 {
		t.Fatalf("matching removal audit count=%d: %v", effects, err)
	}
	wire := settingsDeliveryConnect(t, first, device, "Idle", "", http.StatusOK, false)
	var offered struct {
		CommandUUID string
		Command     struct{ RequestType, Identifier string }
	}
	if err := plist.Unmarshal(wire, &offered); err != nil || offered.CommandUUID != receipt.CommandUUID || offered.Command.RequestType != "RemoveProfile" || offered.Command.Identifier != profileIdentifier {
		t.Fatalf("device offer=%+v: %v", offered, err)
	}
	read("sent")
	settingsDeliveryConnect(t, first, device, "Acknowledged", receipt.CommandUUID, http.StatusOK, true)
	read("awaiting-check-out") // Apple command acknowledgement is not CheckOut.
	settingsDeliveryPut(t, first.DoCheckIn, map[string]any{"MessageType": "CheckOut", "UDID": device, "Topic": topic}, http.StatusOK, true)
	read("checked-out")

	post(request, uuid.NewString(), http.StatusConflict)
	second, _ := newSettingsDeliverySigner(t, h, server, 8191, nil)
	settingsDeliveryCheckin(t, second, device)
	read("not-requested") // Same record, fresh issuance, no Owner release.

	seedRemovalADEProjection(t, h, id, device)
	if reason := read("not-requested"); !strings.Contains(reason, "marked non-removable") {
		t.Fatalf("known non-removable profile reason=%q", reason)
	}
	post(request, uuid.NewString(), http.StatusConflict)
	set(`UPDATE mdm_enrolments SET ade=false`)
	if reason := read("not-requested"); !strings.Contains(reason, "marked non-removable") {
		t.Fatal("clearing the ADE projection forgot the installed profile's non-removable lineage")
	}
	post(request, uuid.NewString(), http.StatusConflict)
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE request_type='RemoveProfile'`).Scan(&effects); err != nil || effects != 1 {
		t.Fatalf("non-removable profile caused another command: total=%d err=%v", effects, err)
	}
	// Vary the synthetic issued profile, not the device's current assignment.
	set(`UPDATE mdm_ade_profiles SET definition='{"is_mdm_removable":true}' WHERE profile_uuid='fixture-profile'`)
	if reason := read("not-requested"); reason != "" {
		t.Fatalf("known removable profile was not offered: %q", reason)
	}
	post(request, uuid.NewString(), http.StatusAccepted)
	read("queued")
}

func TestMDMRemoveManagementAgentGrant(t *testing.T) {
	t.Parallel()
	f := newDestructiveRouteFixture(t, "owner")
	oidcSessions(t, f.h, f.user, 0)
	pool := f.h.ApplicationPool()
	sessions := auth.NewStore(pool)
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	router := oidcRouter(t, httpapi.RouterConfig{
		APITokens:           &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens.EnableReadScopes(), ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMRemoteOperations: &httpapi.MDMRemoteOperationsRoutesConfig{Sessions: sessions, Service: remoteops.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	grant := mintOperationFixture(t, router, f.token, f.csrf, "agent:operations")
	other := mintOperationFixture(t, router, f.token, f.csrf, "agent:operations")
	scoped := mintOperationFixture(t, router, f.token, f.csrf, "fleet:read")
	const request = `{"command":"RemoveManagement"}`
	const key = "fixture-removal-key-0001"
	const pattern = "/api/v1/mdm/enrolments/{enrolmentId}/remote-operations"
	path := strings.Replace(pattern, "{enrolmentId}", destructiveEnrolment, 1)
	browser := func() *httptest.ResponseRecorder {
		r := remoteOperationRequest(f.token, f.csrf, request, key)
		r.URL.Path = path
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	oidcAge(t, f.h, f.user, 30*time.Minute)
	if w := browser(); w.Code != http.StatusForbidden || !bytes.Contains(w.Body.Bytes(), []byte(`"step-up-required"`)) {
		t.Fatalf("aged Owner browser = %d; want 403 step-up-required", w.Code)
	}
	if w := postOperationFixture(router, scoped.Secret, path, request, key); w.Code != http.StatusForbidden {
		t.Fatalf("scoped token = %d; want 403", w.Code)
	}
	assertRemoveManagementEffects(t, f.h, 0)
	first := postOperationFixture(router, grant.Secret, path, request, key)
	var receipt struct{ EnrolmentID, CommandUUID, Command, State string }
	if first.Code != http.StatusAccepted || json.Unmarshal(first.Body.Bytes(), &receipt) != nil || receipt.EnrolmentID != destructiveEnrolment || receipt.Command != "RemoveManagement" || receipt.CommandUUID == "" || receipt.State != "queued" {
		t.Fatalf("valid Owner grant without browser step-up = %d; want 202 for the exact enrolment", first.Code)
	}
	if w := postOperationFixture(router, grant.Secret, path, request, key); w.Code != http.StatusAccepted || !bytes.Equal(w.Body.Bytes(), first.Body.Bytes()) {
		t.Fatalf("same credential replay = %d; want the original receipt", w.Code)
	}
	var raw []byte
	err = pool.QueryRow(t.Context(), `SELECT c.raw_payload
FROM audit_events a JOIN api_agent_domain_events l ON l.event_id=a.id JOIN api_token_audit_events u ON u.id=l.use_event_id
JOIN mdm_commands c ON c.command_uuid=a.data->>'commandUuid' AND c.agent_use_id=u.id
JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=$3 AND q.state='queued'
WHERE a.event_type='mdm.profile-removal.requested' AND a.actor_user_id=$1 AND u.actor_user_id=$1 AND u.actor_token_id=$2
AND a.subject_id=$3 AND c.command_uuid=$4 AND c.request_type='RemoveProfile' AND u.request_operation=$5
AND a.data->>'payloadIdentifier'='app.brewmdm.enrollment'`, f.user, grant.Token.ID, destructiveEnrolment, receipt.CommandUUID, "POST "+pattern).Scan(&raw)
	var wire struct {
		CommandUUID string
		Command     map[string]string
	}
	if err != nil || plist.Unmarshal(raw, &wire) != nil || wire.CommandUUID != receipt.CommandUUID || len(wire.Command) != 2 || wire.Command["RequestType"] != "RemoveProfile" || wire.Command["Identifier"] != "app.brewmdm.enrollment" {
		t.Fatalf("queue did not hold the exact management profile command and maker grant attribution: %v", err)
	}
	openapi := httptest.NewRecorder()
	router.ServeHTTP(openapi, httptest.NewRequest(http.MethodGet, ownerEnrollmentTestOrigin+"/api/v1/openapi.json", nil))
	var document struct {
		Paths map[string]json.RawMessage `json:"paths"`
		Agent map[string]string          `json:"x-agent-credential-operations"`
	}
	if openapi.Code != http.StatusOK || json.Unmarshal(openapi.Body.Bytes(), &document) != nil || !bytes.Contains(document.Paths[pattern], []byte(`"RemoveManagement"`)) {
		t.Fatal("runtime OpenAPI did not advertise the intent on the existing operation")
	}
	if capability, ok := document.Agent["POST "+pattern]; !ok || capability != "" {
		t.Fatal("runtime agent inventory lost the structural Owner grant for the existing route")
	}
	oidcAge(t, f.h, f.user, 0)
	if w := browser(); w.Code != http.StatusConflict {
		t.Fatalf("fresh Owner should pass authority but get a pending-command conflict, got %d", w.Code)
	}
	requestRevoke := ownerLogRequestWithCredentials(http.MethodDelete, "/api/v1/access/api-tokens/"+grant.Token.ID, nil, f.token, f.csrf)
	operationFixtureBrowserHeaders(requestRevoke)
	requestRevoke.Header.Del("Content-Type")
	revocation := httptest.NewRecorder()
	router.ServeHTTP(revocation, requestRevoke)
	if revocation.Code != http.StatusNoContent {
		t.Fatalf("grant revocation = %d; want 204", revocation.Code)
	}
	if w := postOperationFixture(router, grant.Secret, path, request, key); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked grant replay = %d; want 401", w.Code)
	}
	oidcExec(t, f.h, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, f.user)
	if w := postOperationFixture(router, other.Secret, path, request, uuid.NewString()); w.Code != http.StatusConflict {
		t.Fatalf("Admin credential = %d; want pending-command conflict", w.Code)
	}
	oidcExec(t, f.h, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.user)
	if w := postOperationFixture(router, other.Secret, path, request, key); w.Code != http.StatusForbidden {
		t.Fatalf("grant whose issuer lost both administrative roles = %d; want 403", w.Code)
	}
	assertRemoveManagementEffects(t, f.h, 1)
}

func assertRemoveManagementEffects(t *testing.T, h *testdb.Harness, want int) {
	t.Helper()
	var commands, queued, audits, receipts int
	err := h.ApplicationPool().QueryRow(t.Context(), `SELECT
	 (SELECT count(*) FROM mdm_commands WHERE request_type='RemoveProfile'),
	 (SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.request_type='RemoveProfile'),
	 (SELECT count(*) FROM audit_events WHERE event_type='mdm.profile-removal.requested'),
	 (SELECT count(*) FROM mdm_remote_operation_receipts)`).Scan(&commands, &queued, &audits, &receipts)
	if err != nil || commands != want || queued != want || audits != want || receipts != want {
		t.Fatalf("management removal command/queue/audit/receipt = %d/%d/%d/%d, each want %d: %v", commands, queued, audits, receipts, want, err)
	}
}

// Seed the retained ADE read model, not a live enrolment. As in the Activation
// Lock read fixture, the synthetic projection does not replay Apple admission;
// no request runs until the seed transaction and replica-mode setting end.
func seedRemovalADEProjection(t *testing.T, h *testdb.Harness, id uuid.UUID, device string) {
	t.Helper()
	ctx := t.Context()
	tx, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seed := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	const server, profile, serial = "remove-management-ade", "fixture-profile", "FIXTURE-SERIAL"
	version := uuid.New()
	seed(`SET LOCAL session_replication_role = replica`)
	seed(`INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES($1,$2)`, server, version.String())
	seed(`INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition) VALUES($1,$2,'ios',26,0,'{"is_mdm_removable":false}')`, server, profile)
	seed(`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline)
		SELECT i.challenge_sha256,$2,'postgres:mdm-ade-token',$3,$4,$5,a.device_channel_id,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',sha256('m'),sha256('s'),sha256('a'),'{}',8191,now(),now()+interval '15 minutes'
		FROM mdm_certificate_auth_associations a JOIN mdm_issued_profile_identities i USING(certificate_sha256) WHERE a.device_channel_id=$1::varchar(255)`, device, server, version, profile, serial)
	seed(`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at)
		SELECT i.challenge_sha256,$2,$3,a.device_channel_id,1,'active',a.certificate_sha256,a.certificate_sha256,a.device_channel_id,$4,now()
		FROM mdm_certificate_auth_associations a JOIN mdm_issued_profile_identities i USING(certificate_sha256) WHERE a.device_channel_id=$1::varchar(255)`, device, server, serial, id)
	seed(`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, id)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// Mint a real browser session under a synthetic startup-bound connection.
// There is no identity provider service, outbound fetch or local sign-in.
func seedRemovalOIDCAdmin(t *testing.T, h *testdb.Harness) (uuid.UUID, []byte, []byte) {
	t.Helper()
	ctx := t.Context()
	pool := h.ApplicationPool()
	actor, connection, identity := uuid.New(), uuid.New(), uuid.New()
	const issuer = "https://remove-management-issuer.example.test"
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO oidc_connections(id,issuer,client_id,client_secret_reference,client_secret_version_locator,
		token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest)
		VALUES($1,$2,'fixture-client','secret://oidc/synthetic','version/1','client_secret_basic',$3,
		$2||'/.well-known/openid-configuration',sha256('fixture discovery'),$2||'/authorize',$2||'/token',$2||'/keys',1,sha256('fixture config'))`, connection, issuer, ownerEnrollmentTestOrigin+"/api/v1/auth/oidc/callback"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE oidc_connections SET trust_digest=sha256('fixture trust') WHERE id=$1`, connection); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES($1,$2,$3,'fixture-admin',$4)`, identity, connection, issuer, actor); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, actor, identity, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return actor, minted.Credentials.SessionToken, minted.Credentials.CSRFToken
}
