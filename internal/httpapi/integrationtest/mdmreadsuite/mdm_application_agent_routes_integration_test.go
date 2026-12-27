package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

const (
	agentRouteEnrolment = "55555555-5555-4555-8555-555555555555"
	agentRoutePath      = "/api/v1/mdm/applications/agent"
)

type agentRouteFixture struct {
	ctx         context.Context
	h           *testdb.Harness
	router      http.Handler
	session     auth.Session
	token, csrf []byte
}

// newAgentRouteFixture builds a real PostgreSQL macOS 26 supervised device-channel
// enrolment that is DDM-enabled and advertises com.apple.configuration.package,
// then crosses the real DeviceInformation query boundary so supervision is a
// current-generation witness.
func newAgentRouteFixture(t *testing.T, role string) agentRouteFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	h := startMDMDeclarationSyncHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	f := agentRouteFixture{ctx: ctx, h: h, token: bytes.Repeat([]byte{0x61}, 32), csrf: bytes.Repeat([]byte{0x62}, 32)}
	user, sid := uuid.NewString(), uuid.NewString()
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", f.token)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", f.csrf)
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, tokenDigest[:], csrfDigest[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES('agent-route-device','macos','Mac','macOS','26.0',gen_random_uuid())`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised,ddm_client_capabilities) VALUES($1,'agent-route-device','agent-route-device','device',true,1,'topic','magic','aa',true,'{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.package"]}}}')`, agentRouteEnrolment)
	exec(`WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id`, agentRouteEnrolment)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, agentRouteEnrolment)
	exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture explicit enable')`, agentRouteEnrolment)
	f.session = auth.Session{ID: sid, UserID: user, Scope: authz.GeneralSession}
	// The supervision witness is produced by an Owner query; the role under test applies afterwards.
	f.observeSupervision(t, true)
	exec(`UPDATE access_assignments SET role=$2 WHERE user_id=$1`, user, role)

	service, err := appinstall.NewService(h.ApplicationPool(), ownerEnrollmentTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	service.WithAgentPackageDeclarations(declarative.NewPostgresEngine(h.ApplicationPool(), false))
	router := chi.NewRouter()
	if err := httpapi.MountMDMApplicationRoutes(router, httpapi.MDMApplicationRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ManifestBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	f.router = router
	return f
}

func (f agentRouteFixture) observeSupervision(t *testing.T, supervised bool) {
	t.Helper()
	delivery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.session, agentRouteEnrolment, "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	queue := command.NewPostgresQueue(f.h.ApplicationPool())
	e := uuid.MustParse(agentRouteEnrolment)
	if _, err := queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"CommandUUID": delivery.CommandUUID, "Status": "Acknowledged", "UDID": "agent-route-device", "QueryResponses": map[string]any{"ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": supervised}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(f.ctx, e, command.Result{Status: "Acknowledged", CommandUUID: delivery.CommandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

func agentRouteBody() string {
	digest := sha256.Sum256([]byte("operator asserted bytes"))
	body, _ := json.Marshal(map[string]any{"enrolmentId": agentRouteEnrolment, "packageUrl": "https://packages.example.test/operator-chosen.pkg", "sha256": hex.EncodeToString(digest[:]), "size": 17, "chunkSize": 0, "chunkSHA256s": []string{}, "bundleIdentifier": "com.example.operator-selected-verification", "expectedVersion": "2.0"})
	return string(body)
}

func (f agentRouteFixture) post(path, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	request := ownerLogRequestWithCredentials(http.MethodPost, path, bytes.NewBufferString(body), f.token, f.csrf)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if mutate != nil {
		mutate(request)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func (f agentRouteFixture) effects(t *testing.T) (agent, enterprise, queued int) {
	t.Helper()
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_agent_package_deliveries),(SELECT count(*) FROM mdm_enterprise_application_deliveries),(SELECT count(*) FROM mdm_commands WHERE request_type='InstallEnterpriseApplication')`).Scan(&agent, &enterprise, &queued); err != nil {
		t.Fatal(err)
	}
	return agent, enterprise, queued
}

func TestMDMAgentDeliveryRouteCreatesDeclarationForSupervisedEnrolment(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	response := f.post(agentRoutePath, agentRouteBody(), nil)
	if response.Code != http.StatusAccepted || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d cache = %q body = %s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	var receipt appinstall.AgentDelivery
	if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Route != "declaration" || receipt.CommandUUID != nil || receipt.DeclarationID == nil || receipt.State != "declared" || receipt.BundleIdentifier != "com.example.operator-selected-verification" || receipt.ExpectedVersion != "2.0" {
		t.Fatalf("receipt = %+v; want declaration route, no command, declared", receipt)
	}
	var linked bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(
		SELECT 1 FROM mdm_agent_package_deliveries delivery
		JOIN mdm_declarations configuration ON configuration.id=delivery.declaration_id
		JOIN mdm_declaration_revisions config_revision ON config_revision.id=configuration.current_revision_id
		JOIN mdm_declaration_assignments assignment ON assignment.enrolment_id=delivery.enrolment_id
		JOIN mdm_declarations activation ON activation.id=assignment.declaration_id
		JOIN mdm_declaration_revisions activation_revision ON activation_revision.id=activation.current_revision_id
		WHERE delivery.id=$1 AND delivery.route='declaration' AND delivery.declaration_id=$2 AND delivery.enrolment_id=$3
		  AND configuration.declaration_type='com.apple.configuration.package'
		  AND config_revision.payload #>> '{InstallBehavior,Install}' = 'Required'
		  AND activation.declaration_type='com.apple.activation.simple'
		  AND activation_revision.payload->'StandardConfigurations' = jsonb_build_array(configuration.identifier)
	)`, receipt.ID, *receipt.DeclarationID, agentRouteEnrolment).Scan(&linked); err != nil || !linked {
		t.Fatalf("persisted activation links only the delivery's required package configuration = %v; error = %v", linked, err)
	}
	if agent, enterprise, queued := f.effects(t); agent != 1 || enterprise != 0 || queued != 0 {
		t.Fatalf("effects agent=%d enterprise=%d commands=%d; declaration route must not enqueue a command", agent, enterprise, queued)
	}
}

func TestMDMAgentDeliveryRouteKeepsCommandForUnsupervisedEnrolment(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, agentRouteEnrolment); err != nil {
		t.Fatal(err)
	}
	f.observeSupervision(t, false)
	response := f.post(agentRoutePath, agentRouteBody(), nil)
	var receipt appinstall.AgentDelivery
	if response.Code != http.StatusAccepted || json.Unmarshal(response.Body.Bytes(), &receipt) != nil || receipt.Route != "command" || receipt.CommandUUID == nil || receipt.DeclarationID != nil || receipt.State != "pending" {
		t.Fatalf("status = %d body = %s; want command-route receipt", response.Code, response.Body.String())
	}
	if agent, enterprise, queued := f.effects(t); agent != 1 || enterprise != 1 || queued != 1 {
		t.Fatalf("effects agent=%d enterprise=%d commands=%d", agent, enterprise, queued)
	}
}

func TestMDMAgentDeliveryRouteRefusesWhenDeclarativeManagementIsNotEnabled(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	// Keep current supervision and advertised package support; only DDM state is absent.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_enrolment_declarative_state WHERE enrolment_id=$1`, agentRouteEnrolment); err != nil {
		t.Fatal(err)
	}
	t.Run("submission", func(t *testing.T) {
		response := f.post(agentRoutePath, agentRouteBody(), nil)
		if response.Code != http.StatusConflict {
			t.Fatalf("DDM not enabled: status = %d; want 409", response.Code)
		}
		var failure struct {
			Code      string `json:"error"`
			Cause     string `json:"cause"`
			Retryable *bool  `json:"retryable"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil {
			t.Fatal(err)
		}
		if failure.Code != "invalid-state" || failure.Retryable == nil || *failure.Retryable || failure.Cause != "Declarative management is not enabled for this enrolment. Enable it before sending the agent package." {
			t.Fatalf("body = %s; want a non-retryable state error explaining the missing DDM prerequisite", response.Body.String())
		}
	})
	t.Run("console readback", func(t *testing.T) {
		service, err := deviceread.NewService(f.h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
		if err != nil {
			t.Fatal(err)
		}
		service.WithEnrolmentRuntime(true, true)
		router := chi.NewRouter()
		if err := httpapi.MountMDMDeviceRoutes(router, httpapi.MDMDeviceRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
			t.Fatal(err)
		}
		request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+agentRouteEnrolment, nil, f.token, f.csrf)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var detail deviceread.EnrolmentDetail
		if err := json.Unmarshal(response.Body.Bytes(), &detail); response.Code != http.StatusOK || err != nil {
			t.Fatalf("enrolment read status = %d; decode error = %v", response.Code, err)
		}
		for _, action := range detail.Actions {
			if action.Action != "declarative-sync" {
				continue
			}
			if action.Available || action.Reason == nil {
				t.Fatalf("declarative sync = %+v; want a disabled action with a reason", action)
			}
			if *action.Reason != "Declarative management is not enabled. Enable it before sending the agent package." {
				t.Fatalf("declarative sync reason = %q; want the missing DDM prerequisite", *action.Reason)
			}
			return
		}
		t.Fatal("missing declarative sync action in console readback")
	})
	if agent, enterprise, queued := f.effects(t); agent != 0 || enterprise != 0 || queued != 0 {
		t.Fatalf("effects after refusal agent=%d enterprise=%d commands=%d", agent, enterprise, queued)
	}
	var declarations int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_declarations`).Scan(&declarations); err != nil || declarations != 0 {
		t.Fatalf("declarations after refusal = %d; error = %v", declarations, err)
	}
}

func TestMDMAgentDeliveryRouteMapsDuplicateConflict(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	if first := f.post(agentRoutePath, agentRouteBody(), nil); first.Code != http.StatusAccepted {
		t.Fatalf("first status = %d body = %s", first.Code, first.Body.String())
	}
	// A second delivery for the same enrolment and bundle: ErrAgentConflict.
	second := f.post(agentRoutePath, agentRouteBody(), nil)
	if second.Code != http.StatusConflict {
		t.Fatalf("conflict status = %d body = %s; want 409", second.Code, second.Body.String())
	}
	if agent, _, _ := f.effects(t); agent != 1 {
		t.Fatalf("conflict created a second delivery: %d", agent)
	}
}

func TestMDMAgentDeliveryRouteAuthorityFollowsTheGenericOperation(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		role string
		want int
	}{{"owner", http.StatusAccepted}, {"admin", http.StatusAccepted}, {"operator", http.StatusForbidden}, {"auditor", http.StatusForbidden}} {
		t.Run(test.role, func(t *testing.T) {
			f := newAgentRouteFixture(t, test.role)
			response := f.post(agentRoutePath, agentRouteBody(), nil)
			if response.Code != test.want {
				t.Fatalf("%s status = %d body = %s; want %d", test.role, response.Code, response.Body.String(), test.want)
			}
			if agent, _, _ := f.effects(t); (test.want == http.StatusAccepted) != (agent == 1) {
				t.Fatalf("%s delivery count = %d", test.role, agent)
			}
		})
	}
}

func TestMDMAgentDeliveryRouteRefusesBadBrowserContract(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	for name, test := range map[string]struct {
		body   string
		mutate func(*http.Request)
		want   int
	}{
		"missing CSRF header": {agentRouteBody(), func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized},
		"wrong CSRF header":   {agentRouteBody(), func(r *http.Request) { r.Header.Set("X-CSRF-Token", "AAAA") }, http.StatusUnauthorized},
		"missing session":     {agentRouteBody(), func(r *http.Request) { r.Header.Set("Cookie", "") }, http.StatusUnauthorized},
		"foreign origin":      {agentRouteBody(), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.test") }, http.StatusBadRequest},
		"form content type":   {agentRouteBody(), func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusBadRequest},
		"unknown field":       {agentRouteBody()[:len(agentRouteBody())-1] + `,"declare":true}`, nil, http.StatusBadRequest},
		"query string":        {agentRouteBody(), func(r *http.Request) { r.URL.RawQuery = "x=1" }, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			response := f.post(agentRoutePath, test.body, test.mutate)
			if response.Code != test.want {
				t.Fatalf("status = %d body = %s; want %d", response.Code, response.Body.String(), test.want)
			}
		})
	}
	if agent, enterprise, queued := f.effects(t); agent != 0 || enterprise != 0 || queued != 0 {
		t.Fatalf("a refused request left effects agent=%d enterprise=%d commands=%d", agent, enterprise, queued)
	}
}

func TestMDMAgentDeliveryRouteIsSeparateFromTheGenericOperation(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	response := f.post("/api/v1/mdm/applications", agentRouteBody(), nil)
	if response.Code != http.StatusAccepted {
		t.Fatalf("generic status = %d body = %s", response.Code, response.Body.String())
	}
	if agent, enterprise, queued := f.effects(t); agent != 0 || enterprise != 1 || queued != 1 {
		t.Fatalf("generic route reached the agent path: agent=%d enterprise=%d commands=%d", agent, enterprise, queued)
	}
}
