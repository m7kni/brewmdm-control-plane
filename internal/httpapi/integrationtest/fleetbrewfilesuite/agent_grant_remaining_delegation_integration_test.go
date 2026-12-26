package fleetbrewfilesuite

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/micromdm/plist"
)

type remainingABResolver struct {
	material applebusiness.CredentialMaterial
}

func (r remainingABResolver) Resolve(context.Context, applebusiness.InstanceID, applebusiness.CredentialPath) (applebusiness.CredentialMaterial, error) {
	return r.material, nil
}

type remainingABTransport func(*http.Request) (*http.Response, error)

func (fn remainingABTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

// remainingABClient is an Apple Business client with a synthetic credential
// whose every request the transport answers.
func remainingABClient(t *testing.T, transport remainingABTransport) *applebusiness.Client {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	material := applebusiness.CredentialMaterial{
		Version:       "v1",
		ClientID:      "BUSINESSAPI.synthetic-agent",
		KeyID:         "key-agent-1",
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		ExpiresAt:     time.Now().Add(24 * time.Hour),
	}
	client, err := applebusiness.NewClientWithTransport(applebusiness.InstanceID(agentKitOrigin), "/synthetic/ab.json", remainingABResolver{material}, transport)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func remainingSeedEnrolment(t *testing.T, kit *agentKit, osVersion string) string {
	t.Helper()
	enrolmentID := uuid.NewString()
	channel := "rem-deleg-" + uuid.NewString()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS',$2,gen_random_uuid())`, []any{channel, osVersion}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, []any{enrolmentID, channel}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{enrolmentID}},
	} {
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	return enrolmentID
}

func TestAgentGrantBrewfileSearchAndSCIMConsoleRoutes(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		brews := brewfile.NewService(kit.pool, nil, audit.NewPostgresAppender())
		config.Brewfiles = &httpapi.BrewfileRoutesConfig{Sessions: kit.sessions, Service: brews, ExpectedOrigin: agentKitOrigin}
		scimSvc, err := scim.NewService(kit.pool)
		if err != nil {
			t.Fatal(err)
		}
		reportSessions, err := httpapi.NewReportBrowserSessions(kit.sessions, kit.pool)
		if err != nil {
			t.Fatal(err)
		}
		config.SCIM = &httpapi.SCIMRoutesConfig{Service: scimSvc, Sessions: reportSessions, ExpectedOrigin: agentKitOrigin}
	})

	created := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/brewfiles", `{"name":"AlphaAgentSearch","source":"brew \"git\"","authoritative":false}`, "")
	if created.Code != http.StatusCreated {
		t.Fatalf("create brewfile = %d %s, want 201", created.Code, created.Body)
	}
	search := kit.bearer(kit.grant.Secret, http.MethodGet, "/api/v1/brewfiles/search?search=AlphaAgent", "", "")
	if search.Code != http.StatusOK {
		t.Fatalf("brewfiles search = %d %s, want 200", search.Code, search.Body)
	}
	var page brewfile.SearchPage
	kit.decode(search, &page)
	if len(page.Items) != 1 || page.Items[0].Name != "AlphaAgentSearch" {
		t.Fatalf("search page = %+v, want AlphaAgentSearch", page)
	}
	kit.lastUse("GET /api/v1/brewfiles/search")

	mixed := kit.request(http.MethodGet, "/api/v1/brewfiles/search?search=AlphaAgent", "", "")
	mixed.Header.Set("Authorization", "Bearer "+kit.grant.Secret)
	mixed.Header.Set("Sec-Fetch-Site", "same-origin")
	if got := kit.serve(mixed).Code; got != http.StatusBadRequest {
		t.Fatalf("mixed browser header on brewfiles/search = %d, want 400", got)
	}

	statusResp := kit.bearer(kit.grant.Secret, http.MethodGet, "/api/v1/scim/status", "", "")
	if statusResp.Code != http.StatusOK || !strings.Contains(statusResp.Body.String(), `"baseUrl":"`+agentKitOrigin+`/scim/v2"`) {
		t.Fatalf("scim/status = %d %s, want 200", statusResp.Code, statusResp.Body)
	}
	kit.lastUse("GET /api/v1/scim/status")

	const mapping = "/api/v1/scim/group-mappings/ext-agent-group"
	const operation = "PUT /api/v1/scim/group-mappings/{externalGroupId}"
	const previewBody = `{"externalGroupId":"ext-agent-group","role":"auditor","scope":{"kind":"fleet"}}`
	var preview struct{ Version string }
	for _, outcome := range []string{"changed", "no-op"} {
		preview = struct{ Version string }{}
		previewResp := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/scim/group-mappings/preview", previewBody, "")
		if previewResp.Code != http.StatusOK || !strings.Contains(previewResp.Body.String(), `"changes":[]`) || json.Unmarshal(previewResp.Body.Bytes(), &preview) != nil || preview.Version == "" {
			t.Fatalf("scim/group-mappings/preview = %d %s, want 200 with version", previewResp.Code, previewResp.Body)
		}
		kit.lastUse("POST /api/v1/scim/group-mappings/preview")
		put := kit.bearer(kit.grant.Secret, http.MethodPut, mapping, `{"role":"auditor","scope":{"kind":"fleet"},"expectedVersion":"`+preview.Version+`"}`, "")
		if put.Code != http.StatusNoContent {
			t.Fatalf("set mapping = %d %s, want 204", put.Code, put.Body)
		}
		kit.lastUse(operation)
		if outcome == "changed" {
			kit.domainEvent(operation, string(audit.SCIMGroupMappingSet), "")
		}
		var recorded bool
		if err := kit.pool.QueryRow(kit.ctx, `SELECT EXISTS (
			SELECT FROM scim_provisioning_audit_events e JOIN scim_group_role_mappings m ON m.external_group_id=e.subject_id
			WHERE e.operation='mapping.set' AND e.subject_id='ext-agent-group' AND e.actor_kind='api-token'
			AND e.actor_id=$1 AND e.outcome=$2 AND m.configured_by_user_id=$3 AND m.role='auditor' AND NOT m.limited)`,
			kit.grant.Token.ID, outcome, kit.owner.UserID).Scan(&recorded); err != nil || !recorded {
			t.Fatalf("mapping ledger %s, recorded=%v: %v", outcome, recorded, err)
		}
	}
	if w := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/scim/credentials/rotate", "", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("credential rotation without browser headers = %d, want 400", w.Code)
	}
	var empty bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT NOT EXISTS (SELECT FROM scim_bearer_credentials)`).Scan(&empty); err != nil || !empty {
		t.Fatalf("rotation persisted a credential or could not check: %v", err)
	}

	for _, lost := range kit.lostOwnerGrants() {
		for _, tc := range []struct{ method, path, body string }{
			{http.MethodGet, "/api/v1/brewfiles/search?search=AlphaAgent", ""},
			{http.MethodGet, "/api/v1/scim/status", ""},
			{http.MethodPut, mapping, `{"role":"admin","scope":{"kind":"fleet"},"expectedVersion":"` + preview.Version + `"}`},
			{http.MethodPost, "/api/v1/scim/group-mappings/preview", previewBody},
		} {
			if w := kit.bearer(lost.Secret, tc.method, tc.path, tc.body, ""); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s with lost owner = %d %s, want 403 or 401", tc.method, tc.path, w.Code, w.Body)
			}
		}
	}
}

func TestAgentGrantADEReadDefaultsAndAppleBusinessActivities(t *testing.T) {
	t.Parallel()
	transport := remainingABTransport(func(req *http.Request) (*http.Response, error) {
		var body string
		status := http.StatusOK
		switch req.URL.Path {
		case "/auth/oauth2/token":
			body = `{"access_token":"synthetic-ab-token","token_type":"Bearer","scope":"business.api","expires_in":3600}`
		case "/v1/orgDeviceActivities":
			status = http.StatusCreated
			body = `{"data":{"type":"orgDeviceActivities","id":"ab-act-agent-1","attributes":{"status":"COMPLETED"}}}`
		default:
			status = http.StatusNotFound
			body = `{}`
		}
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})
	client := remainingABClient(t, transport)

	const adeServer = "ade-srv-agent-1"
	const abServer = "ab-srv-agent-1"
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		bounds, err := adeprofile.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		deviceReads, err := aderead.NewService(kit.pool, limits, limits.PageItems, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		adeSvc, err := adeprofile.NewService(kit.pool, audit.NewPostgresAppender(), limits, agentKitOrigin, func(context.Context, pgx.Tx) (adesync.ContactDefaults, error) {
			return adesync.ContactDefaults{}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		abSvc, err := applebusiness.NewActivityService(client, kit.pool, audit.NewPostgresAppender(), abServer)
		if err != nil {
			t.Fatal(err)
		}
		config.ADERead = &httpapi.ADEReadRoutesConfig{Sessions: kit.sessions, Service: deviceReads, ExpectedOrigin: agentKitOrigin, Limits: limits}
		config.ADEProfiles = &httpapi.ADEProfileRoutesConfig{Sessions: kit.sessions, Service: adeSvc, ExpectedOrigin: agentKitOrigin, Limits: limits, RequestBytes: bounds.RequestBytes}
		config.AppleBusinessActivities = &httpapi.AppleBusinessActivityRoutesConfig{
			Sessions: kit.sessions, ExpectedOrigin: agentKitOrigin, ResponseBytes: 4096,
			Authorize: func(ctx context.Context, session auth.Session) error {
				return applebusiness.AuthorizeActivities(ctx, kit.pool, session)
			},
			Connected: func(context.Context) bool { return true },
			Lookup:    abSvc.LookupDevice,
			Submit:    abSvc.Submit,
		}
	})

	adeCredVer := uuid.NewString()
	const adeProfileUUID = "PROFILE-AGENT-DEFAULT"
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,1,1,decode(repeat('00',12),'hex'),decode('01','hex'),decode(repeat('00',16),'hex'))`, []any{adeCredVer}},
		{`INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name) VALUES('ade-token','postgres:mdm-ade-token',$1,clock_timestamp()+interval '200 days','synthetic hint',$2,'Synthetic ADE server')`, []any{adeCredVer, adeServer}},
		{`INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES($1,$2)`, []any{adeServer, adeCredVer}},
		{`INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition,defined_credential_version) VALUES($1,$2,'macos',27,0,'{"profile_name":"Agent default"}',$3)`, []any{adeServer, adeProfileUUID, adeCredVer}},
		{`INSERT INTO apple_business_sync_state(singleton,pass_generation,listing_complete_generation,listing_completed_at,linkage_server_id,linkage_complete_generation,linkage_completed_at) VALUES(true,1,1,clock_timestamp(),$1,1,clock_timestamp())`, []any{abServer}},
		{`INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at,migration_capable,activation_lock_locked,detail_observed_at,detail_attempted_at) VALUES('dev-agent-1','SER-AGENT-AB','Mac',clock_timestamp(),1,clock_timestamp(),true,false,clock_timestamp(),clock_timestamp())`, nil},
	} {
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}

	tokenStatus := kit.bearer(kit.grant.Secret, http.MethodGet, "/api/v1/mdm/ade/token-status", "", "")
	if tokenStatus.Code != http.StatusOK || !strings.Contains(tokenStatus.Body.String(), `"serverName":"Synthetic ADE server"`) {
		t.Fatalf("ade/token-status = %d %s, want 200", tokenStatus.Code, tokenStatus.Body)
	}
	kit.lastUse("GET /api/v1/mdm/ade/token-status")

	recordID := aderead.RecordID(adeProfileUUID)
	setDefault := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/ade-profile-defaults/macos", `{"profileId":"`+recordID+`"}`, "")
	if setDefault.Code != http.StatusOK || !strings.Contains(setDefault.Body.String(), `"profileId":"`+recordID+`"`) {
		t.Fatalf("ade-profile-defaults = %d %s, want 200", setDefault.Code, setDefault.Body)
	}
	kit.domainEvent("POST /api/v1/mdm/ade-profile-defaults/{platform}", "mdm.ade-profile.change-resolved", "")

	lookup := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/apple-business/device-activities", `{"action":"lookup","serialNumber":"SER-AGENT-AB"}`, "")
	if lookup.Code != http.StatusOK || !strings.Contains(lookup.Body.String(), `"orgDeviceId":"dev-agent-1"`) {
		t.Fatalf("apple-business lookup = %d %s, want 200", lookup.Code, lookup.Body)
	}
	kit.lastUse("POST /api/v1/mdm/apple-business/device-activities")

	assign := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/apple-business/device-activities", `{"action":"assign","orgDeviceId":"dev-agent-1","destinationServerId":"`+abServer+`","confirmed":true}`, "")
	if assign.Code != http.StatusAccepted || !strings.Contains(assign.Body.String(), `"outcome":"submitted"`) {
		t.Fatalf("apple-business assign = %d %s, want 202", assign.Code, assign.Body)
	}
	var activityID string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT id::text FROM apple_business_activities ORDER BY requested_at DESC LIMIT 1`).Scan(&activityID); err != nil {
		t.Fatal(err)
	}
	kit.attributed("POST /api/v1/mdm/apple-business/device-activities", activityID)
	kit.domainEvent("POST /api/v1/mdm/apple-business/device-activities", "mdm.apple-business.activity-requested", activityID)
	kit.domainEvent("POST /api/v1/mdm/apple-business/device-activities", "mdm.apple-business.activity-resolved", activityID)

	for _, lost := range kit.lostOwnerGrants() {
		if w := kit.bearer(lost.Secret, http.MethodPost, "/api/v1/mdm/ade-profile-defaults/macos", `{"profileId":null}`, ""); w.Code != http.StatusForbidden {
			t.Fatalf("lost owner ade-profile-defaults = %d %s, want 403", w.Code, w.Body)
		}
		if w := kit.bearer(lost.Secret, http.MethodPost, "/api/v1/mdm/apple-business/device-activities", `{"action":"lookup","serialNumber":"SER-AGENT-AB"}`, ""); w.Code != http.StatusForbidden {
			t.Fatalf("lost owner apple-business = %d %s, want 403", w.Code, w.Body)
		}
	}
}

func TestAgentGrantProfileDeliveryActionsAndRetry(t *testing.T) {
	t.Parallel()
	var deliveryStore *profiles.PostgresStore
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		validator, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		deliveryStore = profiles.NewPostgresStore(kit.pool, audit.NewPostgresAppender())
		profileSvc, err := profiles.NewService(deliveryStore, validator)
		if err != nil {
			t.Fatal(err)
		}
		profileSvc.SetLayerAdapter(layercompose.NewAuthoring(kit.pool, validator, nil))
		config.MDMProfiles = &httpapi.MDMProfileRoutesConfig{Sessions: kit.sessions, Service: profileSvc, ExpectedOrigin: agentKitOrigin, UploadBytes: 1 << 20}
	})

	retryEnrolment := remainingSeedEnrolment(t, kit, "15.0")
	createBody := `{"enrolmentId":"` + retryEnrolment + `","displayName":"System extensions","profileIdentifier":"app.example.agent-retry","payload":{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]},"AllowUserOverrides":false}}`
	if w := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/profile-editors/sysext", createBody, "agent-retry-sysext-001"); w.Code != http.StatusAccepted {
		t.Fatalf("create sysext = %d %s, want 202", w.Code, w.Body)
	}
	worker := layercompose.NewWorker(kit.pool, deliveryStore, nil)
	t.Cleanup(func() { _ = worker.Close() })
	if err := worker.Tick(kit.ctx); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(kit.pool, deliveryStore.ObserveCommandResult).WithProfilePollGuard(deliveryStore.GuardQueuedCommands)
	enrolmentUUID := uuid.MustParse(retryEnrolment)
	var actionID string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT a.id::text FROM mdm_profile_route_actions a JOIN mdm_profile_assignments p ON p.id=a.assignment_id WHERE p.enrolment_id=$1 AND a.action='install'`, enrolmentUUID).Scan(&actionID); err != nil {
		t.Fatal(err)
	}
	refuse := func(cmdUUID string) {
		t.Helper()
		if _, err := queue.ReportAndNext(kit.ctx, enrolmentUUID, mdmcommand.Result{Status: "Error", CommandUUID: cmdUUID, Raw: []byte(`<plist version="1.0"><dict><key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>12021</integer></dict></array></dict></plist>`)}); err != nil {
			t.Fatal(err)
		}
	}
	next, err := queue.ReportAndNext(kit.ctx, enrolmentUUID, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" {
		t.Fatalf("original delivery = %#v %v", next, err)
	}
	refuse(next.Command.UUID)
	for i := 1; i <= 10; i++ {
		if _, err := kit.pool.Exec(kit.ctx, `UPDATE mdm_profile_route_actions SET retry_after=NULL WHERE id=$1`, actionID); err != nil {
			t.Fatal(err)
		}
		if _, err := kit.pool.Exec(kit.ctx, `UPDATE mdm_profile_assignments SET retry_after=NULL`); err != nil {
			t.Fatal(err)
		}
		if err := deliveryStore.Reconcile(kit.ctx); err != nil {
			t.Fatal(err)
		}
		if i == 10 {
			break
		}
		next, err = queue.ReportAndNext(kit.ctx, enrolmentUUID, mdmcommand.Result{Status: "Idle"})
		if err != nil || next.Command == nil {
			t.Fatalf("automatic retry %d = %#v %v", i, next, err)
		}
		refuse(next.Command.UUID)
	}

	issuesResp := kit.bearer(kit.grant.Secret, http.MethodGet, "/api/v1/mdm/profiles/enrolments/"+retryEnrolment+"/delivery-actions", "", "")
	if issuesResp.Code != http.StatusOK || !strings.Contains(issuesResp.Body.String(), `"state":"parked"`) {
		t.Fatalf("delivery-actions = %d %s, want 200 parked", issuesResp.Code, issuesResp.Body)
	}
	kit.lastUse("GET /api/v1/mdm/profiles/enrolments/{enrolmentId}/delivery-actions")

	retryPath := "/api/v1/mdm/profiles/enrolments/" + retryEnrolment + "/delivery-actions/" + actionID + "/retry"
	retryResp := kit.bearer(kit.grant.Secret, http.MethodPost, retryPath, `{"failedCommandUuid":"`+next.Command.UUID+`"}`, "")
	if retryResp.Code != http.StatusAccepted {
		t.Fatalf("delivery-actions retry = %d %s, want 202", retryResp.Code, retryResp.Body)
	}
	const retryRoute = "POST /api/v1/mdm/profiles/enrolments/{enrolmentId}/delivery-actions/{actionId}/retry"
	kit.attributed(retryRoute, actionID)
	kit.domainEvent(retryRoute, "mdm.profile.delivery-retry-requested", "")

	kit.revoke()
	if w := kit.bearer(kit.grant.Secret, http.MethodGet, "/api/v1/mdm/profiles/enrolments/"+retryEnrolment+"/delivery-actions", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked delivery-actions = %d %s, want 401", w.Code, w.Body)
	}
	for _, lost := range kit.lostOwnerGrants() {
		if w := kit.bearer(lost.Secret, http.MethodGet, "/api/v1/mdm/profiles/enrolments/"+retryEnrolment+"/delivery-actions", "", ""); w.Code != http.StatusForbidden {
			t.Fatalf("lost owner delivery-actions = %d %s, want 403", w.Code, w.Body)
		}
		if w := kit.bearer(lost.Secret, http.MethodPost, retryPath, `{"failedCommandUuid":"`+next.Command.UUID+`"}`, ""); w.Code != http.StatusForbidden {
			t.Fatalf("lost owner delivery-actions retry = %d %s, want 403", w.Code, w.Body)
		}
	}
}

func TestAgentGrantProfileBackupRestores(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		validator, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		deliveryStore := profiles.NewPostgresStore(kit.pool, audit.NewPostgresAppender())
		profileSvc, err := profiles.NewService(deliveryStore, validator)
		if err != nil {
			t.Fatal(err)
		}
		profileSvc.SetLayerAdapter(layercompose.NewAuthoring(kit.pool, validator, nil))
		config.MDMProfiles = &httpapi.MDMProfileRoutesConfig{Sessions: kit.sessions, Service: profileSvc, ExpectedOrigin: agentKitOrigin, UploadBytes: 1 << 20}
	})

	// PPPC backup restore and uploaded profile backup restore.
	pppcTarget := remainingSeedEnrolment(t, kit, "14.0")
	sourceEnrolment := uuid.NewString()
	pppcBackup, err := json.Marshal(map[string]any{
		"apiVersion":   fleetconfig.APIVersion,
		"kind":         "MDMEditorProfile",
		"key":          "agent-pppc-backup",
		"desiredState": "present",
		"spec": map[string]any{
			"name":              "Agent PPPC backup",
			"profileIdentifier": "com.example.agent-pppc-backup",
			"enrolmentId":       sourceEnrolment,
			"pppc": []map[string]any{{
				"name": "AddressBook",
				"entries": []map[string]any{{
					"Identifier":      "com.example.backup-client",
					"IdentifierType":  "bundleID",
					"CodeRequirement": "identifier com.example.backup-client",
					"Authorization":   "Allow",
				}},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pppcResp := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/profile-editors/pppc/restore/"+pppcTarget, string(pppcBackup), "agent-pppc-restore-001")
	if pppcResp.Code != http.StatusAccepted {
		t.Fatalf("pppc restore = %d %s, want 202", pppcResp.Code, pppcResp.Body)
	}
	var pppcSaved profiles.PPPCEditorSaveResponse
	kit.decode(pppcResp, &pppcSaved)
	kit.attributed("POST /api/v1/mdm/profile-editors/pppc/restore/{enrolmentId}", pppcSaved.Assignment.LayerAssignmentID)

	rawPlist, err := plist.Marshal(map[string]any{
		"PayloadType":        "Configuration",
		"PayloadVersion":     1,
		"PayloadIdentifier":  "com.example.agent-upload-backup",
		"PayloadUUID":        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadDisplayName": "Agent backup login",
		"PayloadContent": []any{map[string]any{
			"PayloadType":       "com.apple.loginwindow",
			"PayloadVersion":    1,
			"PayloadIdentifier": "com.example.agent-upload-backup.settings",
			"PayloadUUID":       "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
			"LoginwindowText":   "Agent restored banner",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	profileBackup, err := json.Marshal(map[string]any{
		"apiVersion":   fleetconfig.APIVersion,
		"kind":         "MDMProfile",
		"key":          "agent-upload-backup",
		"desiredState": "present",
		"spec": map[string]any{
			"name":         "Agent backup login",
			"mobileconfig": base64.StdEncoding.EncodeToString(rawPlist),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	uploadTarget := remainingSeedEnrolment(t, kit, "14.0")
	uploadResp := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/profiles/restore/"+uploadTarget, string(profileBackup), "agent-profile-restore-001")
	if uploadResp.Code != http.StatusAccepted {
		t.Fatalf("profiles restore = %d %s, want 202", uploadResp.Code, uploadResp.Body)
	}
	var uploadSaved profiles.Delivery
	if err := json.Unmarshal(uploadResp.Body.Bytes(), &uploadSaved); err != nil {
		t.Fatal(err)
	}
	kit.attributed("POST /api/v1/mdm/profiles/restore/{enrolmentId}", uploadSaved.LayerAssignmentID)
	if replay := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/profiles/restore/"+uploadTarget, string(profileBackup), "agent-profile-restore-001"); replay.Code != http.StatusAccepted || !bytes.Equal(replay.Body.Bytes(), uploadResp.Body.Bytes()) {
		t.Fatalf("profiles restore replay = %d %s, want identical 202", replay.Code, replay.Body)
	}
	if conflict := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/profiles/restore/"+uploadTarget, string(profileBackup), "agent-profile-restore-002"); conflict.Code != http.StatusConflict {
		t.Fatalf("profiles restore over existing = %d %s, want 409", conflict.Code, conflict.Body)
	}

	kit.revoke()
	if w := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/profiles/restore/"+uploadTarget, string(profileBackup), "agent-profile-restore-revoked"); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked profiles restore = %d %s, want 401", w.Code, w.Body)
	}
	for _, lost := range kit.lostOwnerGrants() {
		if w := kit.bearer(lost.Secret, http.MethodPost, "/api/v1/mdm/profile-editors/pppc/restore/"+pppcTarget, string(pppcBackup), "agent-pppc-restore-lost"); w.Code != http.StatusForbidden {
			t.Fatalf("lost owner pppc restore = %d %s, want 403", w.Code, w.Body)
		}
		if w := kit.bearer(lost.Secret, http.MethodPost, "/api/v1/mdm/profiles/restore/"+uploadTarget, string(profileBackup), "agent-profile-restore-lost"); w.Code != http.StatusForbidden {
			t.Fatalf("lost owner profiles restore = %d %s, want 403", w.Code, w.Body)
		}
	}
}
