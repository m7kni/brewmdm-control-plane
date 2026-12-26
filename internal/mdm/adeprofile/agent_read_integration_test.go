package adeprofile_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestOwnerAgentCredentialReadsADEProfilesAndFleetCertificates(t *testing.T) {
	t.Parallel()
	c := newConsoleWithRoutes(t, func(c *console, config *httpapi.RouterConfig) {
		pool := c.h.ApplicationPool()
		limits := config.ADEProfiles.Limits
		tokens, err := apitoken.NewService(pool)
		if err != nil {
			t.Fatal(err)
		}
		config.APITokens = &httpapi.APITokenRoutesConfig{Sessions: auth.NewStore(pool), Service: tokens.EnableReadScopes(), ExpectedOrigin: consoleOrigin}
		devices, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "example.fixture", UUID: uuid.NewString()}, limits.PageItems)
		if err != nil {
			t.Fatal(err)
		}
		settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
		config.MDMDevices = &httpapi.MDMDeviceRoutesConfig{
			Sessions: auth.NewStore(pool), Service: devices, ExpectedOrigin: consoleOrigin, Limits: limits, ResponseBytes: limits.ResponseBytes,
			FleetCertificates: func(ctx context.Context, session auth.Session, filter deviceread.FleetCertificateFilter) (deviceread.FleetCertificatePage, error) {
				return devices.FleetCertificates(ctx, session, filter, limits, settings, runtimesettings.CertificateExpiryThreshold)
			},
		}
	}, "SERIAL-A")
	enrolment, report := uuid.New(), uuid.New()
	const channel = "certificate-report-fixture"
	const subject = "fixture-subject-not-in-projection"
	fingerprint := strings.Repeat("a", 64)
	c.seed(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation)
VALUES($1,'macOS','27.0','macos','Mac',gen_random_uuid())`, channel)
	c.seed(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally)
VALUES($1,$2,$2,'device',true,true,'topic','magic','aa',1)`, enrolment, channel)
	c.seed(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
SELECT $1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,sha256('cert-report'),authentication_generation FROM mdm_devices WHERE device_channel_id=$3`, report, enrolment, channel)
	c.seed(`INSERT INTO mdm_device_certificates(enrolment_id,source,item_key,state,common_name,subject,issuer,serial_number,not_before,not_after,sha256_fingerprint,declaration_identifier,report_id,observed_at)
VALUES($1,'declarative','fixture','parsed',$2,$2,'fixture-issuer','CAFE',clock_timestamp()-interval '1 day',clock_timestamp()+interval '4 days',$3,'fixture-profile',$4,clock_timestamp())`, enrolment, subject, fingerprint, report)
	c.seed(`INSERT INTO mdm_device_certificate_expiry_receipts(enrolment_id,source,item_key,receipt_id,observed_at,last_positive_receipt_id,last_positive_at)
SELECT enrolment_id,source,item_key,$1,observed_at,$1,observed_at FROM mdm_device_certificates WHERE enrolment_id=$2`, uuid.New(), enrolment)

	change := uuid.New()
	const profiles = "/api/v1/mdm/ade-profiles"
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, profiles, definition(change, nil)), http.StatusAccepted)
	c.run(true)
	beforeProvider := c.apple.calls

	const managementPath = "/api/v1/access/api-tokens"
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, c.owner)
	mint := func(scope apitoken.Scope) apitoken.Minted {
		t.Helper()
		body, err := json.Marshal(map[string]any{"name": string(scope), "scopes": []apitoken.Scope{scope}, "expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)})
		if err != nil {
			t.Fatal(err)
		}
		response := c.request(ownerSession, http.MethodPost, managementPath, string(body))
		var minted apitoken.Minted
		if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &minted) != nil || minted.Secret == "" || minted.Token.ID == "" {
			t.Fatalf("mint %s: status %d, want a credential", scope, response.Code)
		}
		return minted
	}
	agent, scoped := mint(apitoken.AgentOperations), mint(apitoken.FleetRead)
	demotedAgent := mint(apitoken.AgentOperations)
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes' WHERE user_id=$1`, c.owner)
	bearer := func(path, secret string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, consoleOrigin+path, nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		return r
	}
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c.router.ServeHTTP(w, r)
		return w
	}

	const certificates = "/api/v1/mdm/fleet-certificates"
	if w := serve(bearer(certificates, uuid.NewString())); w.Code != http.StatusUnauthorized {
		t.Errorf("invalid header-only bearer = %d, want 401", w.Code)
	}
	mixed := bearer(certificates, agent.Secret)
	mixed.Header.Set("Sec-Fetch-Site", "same-origin")
	if w := serve(mixed); w.Code != http.StatusBadRequest {
		t.Errorf("valid bearer mixed with browser framing = %d, want 400", w.Code)
	}

	paths := []struct{ pattern, path, field string }{
		{profiles, profiles, "profiles"},
		{"/api/v1/mdm/ade-profile-changes/{changeId}", "/api/v1/mdm/ade-profile-changes/" + change.String(), "id"},
		{"/api/v1/mdm/ade-profile-options/{platform}", "/api/v1/mdm/ade-profile-options/macos", "releases"},
		{"/api/v1/mdm/ade-profile-options/{platform}/{release}", "/api/v1/mdm/ade-profile-options/macos/27.0", "setupItems"},
		{certificates, certificates + "?state=expiring", "items"},
	}
	document := decode[struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
	}](c, c.request(ownerSession, http.MethodGet, "/api/v1/openapi.json", ""), http.StatusOK)
	for _, route := range paths {
		t.Run(route.pattern, func(t *testing.T) {
			browser := c.request(ownerSession, http.MethodGet, route.path, "")
			var human, body map[string]any
			if browser.Code != http.StatusOK || json.Unmarshal(browser.Body.Bytes(), &human) != nil {
				t.Fatalf("browser GET %s = %d, want a JSON projection", route.pattern, browser.Code)
			}
			got := serve(bearer(route.path, agent.Secret))
			if got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("full-access credential GET %s = %d, want 200 and no-store", route.pattern, got.Code)
			}
			if json.Unmarshal(got.Body.Bytes(), &body) != nil {
				t.Fatal("non-JSON response to agent")
			}
			delete(human, "asOf") // The profile page uses its own snapshot time.
			delete(body, "asOf")
			if body[route.field] == nil || !reflect.DeepEqual(body, human) {
				t.Fatal("agent did not receive the same projection as the browser Owner")
			}
			if route.pattern == certificates {
				var page deviceread.FleetCertificatePage
				if json.Unmarshal(got.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].EnrolmentID != enrolment || page.Items[0].Fingerprint != fingerprint {
					t.Fatal("report did not contain the current synthetic certificate")
				}
				items, _ := body["items"].([]any)
				item, _ := items[0].(map[string]any)
				for _, field := range []string{"deviceName", "logicalName", "serialNumber"} {
					if value, present := item[field]; !present || value != nil {
						t.Fatalf("unexpected certificate device projection for %s", field)
					}
				}
				if len(item) != 11 || item["modelName"] != "Mac" || item["state"] != "expiring" || page.Items[0].Issuer == nil || page.Items[0].Profile == nil ||
					strings.Contains(got.Body.String(), subject) || strings.Contains(got.Body.String(), "fixture-issuer") || strings.Contains(got.Body.String(), "fixture-profile") {
					t.Fatal("report exposed values beyond the masked metadata projection")
				}
			}
			if w := c.request(0, http.MethodGet, route.path, ""); w.Code != http.StatusUnauthorized {
				t.Errorf("anonymous read = %d, want 401", w.Code)
			}
			if w := serve(bearer(route.path, scoped.Secret)); w.Code != http.StatusForbidden {
				t.Errorf("narrow fleet token = %d, want 403", w.Code)
			}
			operation := http.MethodGet + " " + route.pattern
			var uses int
			err := c.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM api_token_audit_events
WHERE operation='use' AND actor_kind='api-token' AND actor_token_id=$1 AND subject_token_id=$1 AND actor_user_id=$2 AND request_operation=$3`, agent.Token.ID, c.owner, operation).Scan(&uses)
			if err != nil || uses != 1 {
				t.Fatalf("recorded token/Owner/route uses = %d (%v), want 1", uses, err)
			}
			if document.Operations[operation] != "fleet.read" {
				t.Error("live OpenAPI does not describe the mounted bearer capability")
			}
		})
	}
	if w := serve(bearer(certificates+"?reveal=true", agent.Secret)); w.Code != http.StatusBadRequest {
		t.Errorf("certificate report accepted a reveal parameter (status %d)", w.Code)
	}
	missing := "/api/v1/mdm/ade-profile-changes/" + uuid.NewString()
	if w := serve(bearer(missing, agent.Secret)); w.Code != http.StatusNotFound {
		t.Errorf("unknown change = %d, want 404", w.Code)
	}
	for _, path := range []string{
		profiles + "?other=fixture",
		"/api/v1/mdm/ade-profile-options/unknown-platform",
		"/api/v1/mdm/ade-profile-options/macos/99.0",
	} {
		if w := serve(bearer(path, agent.Secret)); w.Code != http.StatusBadRequest {
			t.Errorf("invalid profile read %s = %d, want 400", path, w.Code)
		}
	}
	// An existing change for another account is just as invisible as a
	// missing one. List and detail must agree about the account boundary.
	otherAccountChange := uuid.New()
	c.seed(`INSERT INTO mdm_ade_profile_changes(id,server_id,kind,platform,os_major,os_minor,definition,device_count,request_digest,requested_by_user_id,requested_at,outcome)
SELECT $1,'another-server',kind,platform,os_major,os_minor,definition,device_count,request_digest,requested_by_user_id,clock_timestamp(),'pending'
FROM mdm_ade_profile_changes WHERE id=$2`, otherAccountChange, change)
	otherAccountPath := "/api/v1/mdm/ade-profile-changes/" + otherAccountChange.String()
	for _, w := range []*httptest.ResponseRecorder{
		c.request(ownerSession, http.MethodGet, otherAccountPath, ""),
		serve(bearer(otherAccountPath, agent.Secret)),
	} {
		if w.Code != http.StatusNotFound {
			t.Errorf("change for another account = %d, want 404", w.Code)
		}
	}
	for _, listed := range decode[adeprofile.Page](c, serve(bearer(profiles, agent.Secret)), http.StatusOK).Changes {
		if listed.ID == otherAccountChange.String() {
			t.Error("profile list returned a change from another account")
		}
	}
	if c.apple.calls != beforeProvider {
		t.Fatal("a read contacted the provider")
	}
	if w := c.request(ownerSession, http.MethodDelete, managementPath+"/"+agent.Token.ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("revoke fixture credential = %d, want 204", w.Code)
	}
	if w := serve(bearer(profiles, agent.Secret)); w.Code != http.StatusUnauthorized {
		t.Errorf("revoked credential = %d, want 401", w.Code)
	}
	// Issue #89 (docs/design/roles-and-scoped-access/design.md step 07): Owners
	// and Admins may issue agent credentials, so losing both roles (Operator
	// still retains browser fleet.read) ends agent use without recording uses.
	c.seed(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, c.owner)
	for _, route := range paths[:4] {
		if w := c.request(ownerSession, http.MethodGet, route.path, ""); w.Code != http.StatusOK {
			t.Errorf("issuer's remaining browser fleet.read on %s = %d, want 200", route.pattern, w.Code)
		}
		if w := serve(bearer(route.path, demotedAgent.Secret)); w.Code != http.StatusForbidden {
			t.Errorf("demoted issuer on %s = %d, want 403", route.pattern, w.Code)
		}
	}
	var refusedUses int
	if err := c.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM api_token_audit_events
WHERE operation='use' AND actor_token_id=$1`, demotedAgent.Token.ID).Scan(&refusedUses); err != nil || refusedUses != 0 {
		t.Fatalf("refused demoted credential recorded %d uses (%v), want zero", refusedUses, err)
	}
}
