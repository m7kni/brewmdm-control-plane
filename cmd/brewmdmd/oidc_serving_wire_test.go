package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// confirmIdentityProvider follows the in-place step-up through the synthetic
// provider, and proves the callback did not replace either browser cookie.
func (console *firstOwnerConsole) confirmIdentityProvider(account consoleAccount, subject string) {
	t := console.t
	t.Helper()
	const returnNonce = "return-nonce-0123456789ab"
	begin := console.browserRequest(account, http.MethodPost, "/api/v1/session/step-up/identity-provider/start", `{"returnNonce":"`+returnNonce+`"}`)
	var attempt struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	if begin.Code != http.StatusOK || json.Unmarshal(begin.Body.Bytes(), &attempt) != nil {
		t.Fatalf("step-up did not start: %d", begin.Code)
	}
	cookies := begin.Result().Cookies()
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0].Name, "__Host-brewmdm-oidc-step-up-") || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatal("step-up did not set an isolated callback cookie")
	}
	callback := console.providerCallback(subject, attempt.AuthorizationURL, cookies[0])
	returned, err := url.Parse(callback.Header().Get("Location"))
	if err != nil || callback.Code != http.StatusSeeOther || returned.Path != "/step-up/complete" || returned.Query().Get("result") != "confirmed" || returned.Query().Get("nonce") != returnNonce {
		t.Fatalf("step-up callback did not confirm and return the original attempt: %d", callback.Code)
	}
	for _, cookie := range callback.Result().Cookies() {
		if cookie.Name == account.session.Name || cookie.Name == account.csrf.Name {
			t.Fatal("step-up replaced a browser credential")
		}
	}
}

// This uses the serving command's service, router and final HTTP assembly over
// PostgreSQL, with a real TLS authorization and code exchange. The synthetic
// provider does not install a browser session or replace any control-plane route.
func TestServingOIDCHumanSessionAndIndependentAuthorities(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	limits, err := adminapi.LimitsV1()
	must(err)
	tokens, err := apitoken.NewService(pool)
	must(err)
	directory, err := scim.NewService(pool)
	must(err)
	fleet, err := fleetconfig.NewService(pool, fleetconfig.Limits{MaximumTargets: int(protocolruntime.OperationCommandOperationTargets)})
	must(err)
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(routes *httpapi.RouterConfig) {
		sessions := routes.BrowserSessions
		reports, err := httpapi.NewReportBrowserSessions(sessions, pool)
		must(err)
		appender := audit.NewPostgresAppender()
		routes.SCIM = &httpapi.SCIMRoutesConfig{Service: directory, Sessions: reports, ExpectedOrigin: firstOwnerOrigin}
		routes.APITokens = &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin}
		routes.FleetConfig = &httpapi.FleetConfigRoutesConfig{Sessions: sessions, Tokens: tokens, Service: fleet, ExpectedOrigin: firstOwnerOrigin}
		routes.OwnerWaveTwo = &httpapi.OwnerWaveTwoRoutesConfig{
			Sessions: sessions, Reads: ownerread.NewService(pool, limits.PageItems, limits.ResponseBytes),
			Activation: policy.NewService(pool, nil, appender), Compliance: compliance.NewService(pool, appender),
			ExpectedOrigin: firstOwnerOrigin, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		}
		mdmReads, _, err := newMDMDeviceRuntime(config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{}}, pool, sessions, limits)
		must(err)
		routes.MDMDevices = mdmReads
	})

	const sessionPath = "/api/v1/session"
	readSession := func(account consoleAccount, authenticated, wantLinuxEnrolmentDisabled bool) (string, string) {
		t.Helper()
		var view struct {
			Authenticated bool   `json:"authenticated"`
			UserID        string `json:"userId"`
			Role          string `json:"role"`
		}
		response := console.browserRequest(account, http.MethodGet, sessionPath, "")
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &view) != nil || view.Authenticated != authenticated {
			t.Fatalf("session status=%d authenticated=%t, want %t", response.Code, view.Authenticated, authenticated)
		}
		var fields map[string]json.RawMessage
		must(json.Unmarshal(response.Body.Bytes(), &fields))
		want := []string{
			"absoluteExpiresAt", "authenticated", "capabilities", "displayName", "idleExpiresAt",
			"ownerAuthority", "role", "scope", "userId",
		}
		if authenticated {
			want = append(want, "assignments")
			var grants []struct{ ID, Role string }
			must(json.Unmarshal(fields["assignments"], &grants))
			if len(grants) != 1 || grants[0].Role != view.Role || uuid.Validate(grants[0].ID) != nil {
				t.Fatal("session did not return the current assignment")
			}
		}
		if wantLinuxEnrolmentDisabled {
			want = append(want, "linuxEnrolmentDisabled")
			if string(fields["linuxEnrolmentDisabled"]) != "true" {
				t.Fatal("the current browser session did not report unconfigured Linux enrolment")
			}
		}
		slices.Sort(want)
		if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, want) {
			t.Fatalf("session members = %v, want %v", got, want)
		}
		return view.Role, view.UserID
	}
	readSession(consoleAccount{}, false, false)
	fixture, err := os.ReadFile("../../web/e2e/fixtures/oidc-refusal.json")
	must(err)
	var refused struct {
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
	}
	must(json.Unmarshal(fixture, &refused))
	result := console.signInCallback("unassigned-subject")
	if result.Code != refused.Status || result.Body.Len() != 0 {
		t.Fatalf("unassigned identity with JIT off: status %d, want empty %d response", result.Code, refused.Status)
	}
	for name, want := range refused.Headers {
		if values := result.Header().Values(name); len(values) != 1 || values[0] != want {
			t.Fatalf("refused callback did not match fixture header %s", name)
		}
	}
	var attempts, consumed, sessions int
	must(pool.QueryRow(ctx, `SELECT count(*), count(consumed_at), (SELECT count(*) FROM sessions) FROM oidc_authorization_attempts`).Scan(&attempts, &consumed, &sessions))
	if attempts != 1 || consumed != 1 || sessions != 0 {
		t.Fatalf("refused callback left %d attempts, %d consumed, %d sessions; want 1, 1, 0", attempts, consumed, sessions)
	}
	owner := console.signIn(oidcOnlySubject)
	role, ownerID := readSession(owner, true, true)
	if role != "owner" || uuid.Validate(ownerID) != nil {
		t.Fatalf("emergency identity role = %q", role)
	}
	refresh := console.browserRequest(owner, http.MethodPost, sessionPath+"/refresh", "{}")
	if refresh.Code != http.StatusOK || fixtureCookie(t, refresh, owner.session.Name).Value != owner.session.Value || fixtureCookie(t, refresh, owner.csrf.Name).Value != owner.csrf.Value {
		t.Fatalf("refresh did not keep the same cookies: %d", refresh.Code)
	}
	const elevation = sessionPath + "/step-up"
	if status := console.call(owner, http.MethodPost, elevation+"/end", "{}", nil); status != http.StatusOK {
		t.Fatalf("end initial elevation = %d", status)
	}
	const admissionBody = `{"jitEnabled":true,"expectedRevision":1,"providerAssignmentRestricted":true}`
	const admissionPath = "/api/v1/oidc/admission"
	if status := console.call(owner, http.MethodPut, admissionPath, admissionBody, nil); status != http.StatusForbidden {
		t.Fatalf("admission before step-up = %d", status)
	}
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	if status := console.call(owner, http.MethodPut, admissionPath, admissionBody, nil); status != http.StatusOK {
		t.Fatalf("same session still cannot change admission after step-up: %d", status)
	}
	if role, _ := readSession(console.signIn("unassigned-subject"), true, false); role != "auditor" {
		t.Fatalf("admitted identity role = %q", role)
	}

	var document struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas         map[string]json.RawMessage `json:"schemas"`
			SecuritySchemes map[string]json.RawMessage `json:"securitySchemes"`
		} `json:"components"`
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/openapi.json", "", &document); status != http.StatusOK {
		t.Fatalf("read OpenAPI = %d", status)
	}
	for path, method := range map[string]string{
		sessionPath: "get", sessionPath + "/refresh": "post", sessionPath + "/logout": "post",
		"/api/v1/auth/oidc/start": "get", "/api/v1/auth/oidc/callback": "get", "/api/v1/oidc/connection": "get",
		elevation + "/identity-provider/start":  "post",
		elevation + "/identity-provider/cancel": "post",
		admissionPath:                           "put", "/api/v1/devices": "get", "/api/v1/mdm/enrolments": "get",
		"/scim/v2/ServiceProviderConfig": "get", "/api/v1/fleet-config/export": "post",
	} {
		if document.Paths[path][method] == nil {
			t.Errorf("surviving OpenAPI operation missing: %s %s", method, path)
		}
	}
	// Assert every retired human sign-in, bootstrap, passkey, invitation, magic-link,
	// recovery and per-reveal challenge method/path is absent from both the
	// serving router and its published OpenAPI document (#1669 AC2).
	const sampleID = "11111111-1111-4111-8111-111111111111"
	retiredRoutes := []struct {
		method, openAPIPath, requestPath string
		wantStatus                       int
	}{
		{http.MethodPost, "/api/v1/bootstrap/registration/options", "/api/v1/bootstrap/registration/options", http.StatusNotFound},
		{http.MethodPost, "/api/v1/bootstrap/registration/verify", "/api/v1/bootstrap/registration/verify", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/options", "/api/v1/authentication/options", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/verify", "/api/v1/authentication/verify", http.StatusNotFound},
		{http.MethodGet, "/api/v1/auth/sign-in-options", "/api/v1/auth/sign-in-options", http.StatusNotFound},
		{http.MethodGet, "/api/v1/authentication/credentials", "/api/v1/authentication/credentials", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/credentials/registration/options", "/api/v1/authentication/credentials/registration/options", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/credentials/registration/verify", "/api/v1/authentication/credentials/registration/verify", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/credentials/{credentialId}/revoke", "/api/v1/authentication/credentials/" + sampleID + "/revoke", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/magic-link/request", "/api/v1/authentication/magic-link/request", http.StatusNotFound},
		{http.MethodGet, "/email/confirm", "/email/confirm", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/recovery/request", "/api/v1/authentication/recovery/request", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/recovery/consume", "/api/v1/authentication/recovery/consume", http.StatusNotFound},
		{http.MethodGet, "/api/v1/authentication/recovery/address", "/api/v1/authentication/recovery/address", http.StatusNotFound},
		{http.MethodPut, "/api/v1/authentication/recovery/address", "/api/v1/authentication/recovery/address", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/recovery/registration/options", "/api/v1/authentication/recovery/registration/options", http.StatusNotFound},
		{http.MethodPost, "/api/v1/authentication/recovery/registration/verify", "/api/v1/authentication/recovery/registration/verify", http.StatusNotFound},
		{http.MethodGet, "/api/v1/access/invitations", "/api/v1/access/invitations", http.StatusNotFound},
		{http.MethodPost, "/api/v1/invitations", "/api/v1/invitations", http.StatusNotFound},
		{http.MethodPost, "/api/v1/invitations/{invitationId}/resend", "/api/v1/invitations/" + sampleID + "/resend", http.StatusNotFound},
		{http.MethodPost, "/api/v1/invitations/acceptance/begin", "/api/v1/invitations/acceptance/begin", http.StatusNotFound},
		{http.MethodPost, "/api/v1/invitations/acceptance/finish", "/api/v1/invitations/acceptance/finish", http.StatusNotFound},
		{http.MethodPost, "/api/v1/development/session", "/api/v1/development/session", http.StatusNotFound},
		{http.MethodPost, "/api/v1/oidc/connection", "/api/v1/oidc/connection", http.StatusMethodNotAllowed},
		{http.MethodPost, "/api/v1/oidc/connection/rotate", "/api/v1/oidc/connection/rotate", http.StatusNotFound},
		{http.MethodPut, "/api/v1/access/users/{userId}/display-name", "/api/v1/access/users/" + sampleID + "/display-name", http.StatusNotFound},
		{http.MethodPost, elevation + "/options", elevation + "/options", http.StatusNotFound},
		{http.MethodPost, elevation + "/verify", elevation + "/verify", http.StatusNotFound},
		{http.MethodPost, "/api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal-challenge", "/api/v1/mdm/filevault/devices/" + sampleID + "/recovery-key/reveal-challenge", http.StatusNotFound},
		{http.MethodPost, "/api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal-challenge", "/api/v1/mdm/enrolments/" + sampleID + "/activation-lock/bypass-code/reveal-challenge", http.StatusNotFound},
	}
	for _, route := range retiredRoutes {
		if document.Paths[route.openAPIPath][strings.ToLower(route.method)] != nil {
			t.Errorf("retired OpenAPI operation is present: %s %s", route.method, route.openAPIPath)
		}
		body := "{}"
		if route.method == http.MethodGet {
			body = ""
		}
		if got := console.call(owner, route.method, route.requestPath, body, nil); got != route.wantStatus {
			t.Errorf("retired serving route %s %s = %d, want %d", route.method, route.requestPath, got, route.wantStatus)
		}
	}
	for _, schema := range []string{
		"SignInOptions", "BrowserCredential", "BrowserCredentialList", "BrowserCredentialEnvelope", "BrowserCredentialRegistrationRequest",
		"BrowserCredentialOptions", "BrowserCredentialRevokeResponse", "BrowserStepUpRequest", "BrowserStepUpResponse",
		"MagicLinkRequestV1", "MagicLinkConfirmationV2", "MagicLinkStatusV1",
		"RecoveryAddressV1", "RecoveryRequestV1", "RecoveryConsumeV1", "RecoveryCredentialVerifyV1", "RecoveryAddressStatusV1",
		"AccessInvitationV1", "AccessInvitationPageV1", "OIDCConnectionMutationV1",
	} {
		if document.Components.Schemas[schema] != nil {
			t.Errorf("retired OpenAPI schema is present: %s", schema)
		}
	}
	for _, scheme := range []string{"RecoverySessionCookie", "RecoveryCSRFCookie"} {
		if document.Components.SecuritySchemes[scheme] != nil {
			t.Errorf("retired OpenAPI security scheme is present: %s", scheme)
		}
	}
	var sessionSchema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	must(json.Unmarshal(document.Components.Schemas["BrowserSessionView"], &sessionSchema))
	if sessionSchema.Properties["freshNative"] != nil || sessionSchema.Properties["recoveryAddress"] != nil || len(sessionSchema.Required) != 9 {
		t.Errorf("BrowserSessionView schema still carries retired local fields: required=%v", sessionSchema.Required)
	}
	var elevationSchema struct {
		Properties struct {
			Method struct {
				Enum []string `json:"enum"`
			} `json:"method"`
		} `json:"properties"`
	}
	must(json.Unmarshal(document.Components.Schemas["BrowserSessionElevation"], &elevationSchema))
	if !slices.Equal(elevationSchema.Properties.Method.Enum, []string{"identity-provider", "none"}) {
		t.Errorf("BrowserSessionElevation.method enum = %v, want [identity-provider none]", elevationSchema.Properties.Method.Enum)
	}

	deviceID := uuid.NewString()
	_, err = pool.Exec(ctx, `INSERT INTO managed_endpoints (id, name, placement, endpoint_update_variant, status, enrollment_approving_owner_user_id, authority_version, platform, homebrew_prefix, created_at, last_seen_at)
VALUES ($1, 'Fixture computer', 'fixture', 'test', 'active', $2, 1, 'macos', '/opt/homebrew', clock_timestamp(), clock_timestamp())`, deviceID, ownerID)
	must(err)
	devices := console.browserRequest(owner, http.MethodGet, "/api/v1/devices", "")
	if devices.Code != http.StatusOK || !strings.Contains(devices.Body.String(), deviceID) {
		t.Fatalf("fleet did not return the seeded device: %d", devices.Code)
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/mdm/enrolments", "", nil); status != http.StatusOK {
		t.Fatalf("MDM enrolments read: %d", status)
	}

	const exportPath = "/api/v1/fleet-config/export"
	const exportBody = `{"sourceRevision":"0123456789abcdef0123456789abcdef01234567","scope":{"mode":"complete"}}`
	bearer := func(method, path, secret, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, firstOwnerOrigin+path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+secret)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		return console.record(request)
	}
	predecessor, replacement := console.replaceFixtureExportToken(ctx, pool, owner, ownerID, func(secret string) int {
		return bearer(http.MethodPost, exportPath, secret, exportBody).Code
	})
	// SCIM credential issuance still needs a fresh proof of its own.
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	rotate := console.browserRequest(owner, http.MethodPost, "/api/v1/scim/credentials/rotate", "")
	var provisioner struct {
		Token string `json:"token"`
	}
	if rotate.Code != http.StatusCreated || json.Unmarshal(rotate.Body.Bytes(), &provisioner) != nil || provisioner.Token == "" {
		t.Fatalf("SCIM credential was not issued: %d", rotate.Code)
	}
	logout := console.browserRequest(owner, http.MethodPost, sessionPath+"/logout", "{}")
	if logout.Code != http.StatusOK || fixtureCookie(t, logout, owner.session.Name).MaxAge >= 0 || fixtureCookie(t, logout, owner.csrf.Name).MaxAge >= 0 {
		t.Fatalf("logout did not expire both cookies: %d", logout.Code)
	}
	readSession(owner, false, false)

	idp.server.Close()
	if response := bearer(http.MethodPost, exportPath, predecessor, exportBody); response.Code != http.StatusUnauthorized {
		t.Fatalf("revoked predecessor with provider down: %d, want 401", response.Code)
	}
	if response := bearer(http.MethodPost, exportPath, replacement, exportBody); response.Code != http.StatusOK {
		t.Fatalf("replacement export with provider down: %d", response.Code)
	}
	if response := bearer(http.MethodPost, "/api/v1/fleet-config/plan", replacement, exportBody); response.Code != http.StatusForbidden {
		t.Fatalf("an export-only token could reach plan, or did not reach its scope check: %d", response.Code)
	}
	if response := bearer(http.MethodGet, "/scim/v2/ServiceProviderConfig", provisioner.Token, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig`) {
		t.Fatalf("SCIM with provider down: %d", response.Code)
	}
}

// TestServingOIDCScopedAPITokenRotation exercises the dedicated rotate route
// as an ordinary assigned Owner, not the reserved emergency identity.
func TestServingOIDCScopedAPITokenRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
	pool := harness.ApplicationPool()
	tokens, err := newServingAPITokenService(pool)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := fleetconfig.NewService(pool, fleetconfig.Limits{MaximumTargets: int(protocolruntime.OperationCommandOperationTargets)})
	if err != nil {
		t.Fatal(err)
	}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(routes *httpapi.RouterConfig) {
		sessions := routes.BrowserSessions
		routes.APITokens = &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin}
		routes.FleetConfig = &httpapi.FleetConfigRoutesConfig{Sessions: sessions, Tokens: tokens, Service: fleet, ExpectedOrigin: firstOwnerOrigin}
	})
	ownerID := uuid.NewString()
	if tag, err := pool.Exec(ctx, `WITH person AS (
		INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id
	), fixture_owner AS (
		INSERT INTO access_assignments(user_id,role,role_source,limited)
		SELECT id,'owner','local',false FROM person RETURNING user_id AS id
	) INSERT INTO oidc_identities (connection_id, issuer, subject, user_id, state)
	SELECT c.id, c.issuer, $2, u.id, 'active' FROM oidc_connections c CROSS JOIN fixture_owner u
	WHERE c.state='active'`, ownerID, ordinaryOIDCOwnerSubject); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("assign the synthetic ordinary Owner to the startup-bound provider")
	}
	owner := console.signIn(ordinaryOIDCOwnerSubject)
	console.confirmIdentityProvider(owner, ordinaryOIDCOwnerSubject)

	const collection = "/api/v1/access/api-tokens"
	const name = "fixture export rotation"
	scopes := []apitoken.Scope{apitoken.FleetConfigExport}
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	mint := console.browserRequest(owner, http.MethodPost, collection, `{"name":"`+name+`","scopes":["fleet-config:export"],"expiresAt":"`+expires.Format(time.RFC3339)+`"}`)
	var old apitoken.Minted
	if mint.Code != http.StatusCreated || json.Unmarshal(mint.Body.Bytes(), &old) != nil || old.Secret == "" ||
		uuid.Validate(old.Token.ID) != nil || old.Token.CreatedByUserID != ownerID || !slices.Equal(old.Token.Scopes, scopes) {
		t.Fatalf("mint the ordinary Owner's fixture grant: status %d", mint.Code)
	}
	oldPath := collection + "/" + old.Token.ID
	emptyBrowserMutation := func(method, path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, firstOwnerOrigin+path, nil).WithContext(ctx)
		request.Header.Set("Origin", firstOwnerOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("X-CSRF-Token", owner.csrf.Value)
		request.AddCookie(owner.csrf)
		request.AddCookie(owner.session)
		return console.record(request)
	}
	auditEvents := func() []apitoken.AuditEvent {
		t.Helper()
		response := console.browserRequest(owner, http.MethodGet, "/api/v1/access/api-token-audit-events", "")
		var ledger struct{ Items []apitoken.AuditEvent }
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &ledger) != nil {
			t.Fatalf("read committed API-token audit: status %d", response.Code)
		}
		return ledger.Items
	}
	if status := console.call(owner, http.MethodPost, "/api/v1/session/step-up/end", "{}", nil); status != http.StatusOK {
		t.Fatalf("end elevation before rotation: status %d", status)
	}
	refused := emptyBrowserMutation(http.MethodPost, oldPath+"/rotate")
	var failure struct {
		Code string `json:"error"`
	}
	if refused.Code != http.StatusForbidden || json.Unmarshal(refused.Body.Bytes(), &failure) != nil || failure.Code != "step-up-required" {
		t.Fatalf("rotation without elevation: status %d, want 403 step-up-required", refused.Code)
	}
	var before struct{ Items []apitoken.Token }
	if status := console.call(owner, http.MethodGet, collection, "", &before); status != http.StatusOK || len(before.Items) != 1 ||
		before.Items[0].ID != old.Token.ID || !before.Items[0].ExpiresAt.Equal(expires) || before.Items[0].RevokedAt != nil {
		t.Fatal("refused rotation changed the source grant or issued a replacement")
	}
	if events := auditEvents(); len(events) != 1 || events[0].Operation != "mint" || events[0].SubjectTokenID != old.Token.ID {
		t.Fatal("refused rotation committed token audit beyond the source mint")
	}

	// The callback leaves both original browser cookies intact. Retry with
	// the very same session and request, not a newly signed-in browser.
	console.confirmIdentityProvider(owner, ordinaryOIDCOwnerSubject)
	rotated := emptyBrowserMutation(http.MethodPost, oldPath+"/rotate")
	var replacement apitoken.Rotation
	if rotated.Code != http.StatusCreated || rotated.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(rotated.Body.Bytes(), &replacement) != nil || replacement.Secret == "" || replacement.Secret == old.Secret ||
		uuid.Validate(replacement.Token.ID) != nil || replacement.Token.ID == old.Token.ID || replacement.Token.Name != name ||
		replacement.Token.CreatedByUserID != ownerID || !slices.Equal(replacement.Token.Scopes, scopes) ||
		!replacement.PreviousExpiresAt.Equal(expires) || !replacement.Token.ExpiresAt.After(expires) {
		t.Fatalf("elevated rotation did not issue the exact replacement grant: status %d", rotated.Code)
	}

	idp.server.Close()
	const exportBody = `{"sourceRevision":"0123456789abcdef0123456789abcdef01234567","scope":{"mode":"complete"}}`
	const exportPath = "/api/v1/fleet-config/export"
	use := func(path, secret string) int {
		request := httptest.NewRequest(http.MethodPost, firstOwnerOrigin+path, strings.NewReader(exportBody)).WithContext(ctx)
		request.Header.Set("Authorization", "Bearer "+secret)
		request.Header.Set("Content-Type", "application/json")
		return console.record(request).Code
	}
	// Rotation preserves the overlap. An explicit revoke ends it early.
	if status := use(exportPath, old.Secret); status != http.StatusOK {
		t.Fatalf("old grant during overlap: status %d, want 200", status)
	}
	if status := emptyBrowserMutation(http.MethodDelete, oldPath).Code; status != http.StatusNoContent {
		t.Fatalf("revoke the predecessor: status %d, want 204", status)
	}
	if status := use(exportPath, old.Secret); status != http.StatusUnauthorized {
		t.Fatalf("revoked predecessor: status %d, want 401", status)
	}
	if status := use(exportPath, replacement.Secret); status != http.StatusOK {
		t.Fatalf("replacement export without browser or provider: status %d, want 200", status)
	}
	if status := use("/api/v1/fleet-config/plan", replacement.Secret); status != http.StatusForbidden {
		t.Fatalf("replacement outside original scope: status %d, want 403", status)
	}

	type eventKey struct{ operation, subject string }
	want := map[eventKey]string{
		{"mint", old.Token.ID}: "browser-user", {"rotate", old.Token.ID}: "browser-user", {"revoke", old.Token.ID}: "browser-user",
		{"mint", replacement.Token.ID}: "browser-user", {"use", old.Token.ID}: "api-token", {"use", replacement.Token.ID}: "api-token",
	}
	for _, event := range auditEvents() {
		key := eventKey{event.Operation, event.SubjectTokenID}
		kind, expected := want[key]
		if !expected || event.ActorKind != kind || event.ActorSCIMCredentialID != nil || !slices.Equal(event.Scopes, scopes) {
			t.Fatal("unexpected or duplicate scoped API-token audit")
		}
		if kind == "browser-user" && (event.ActorUserID == nil || *event.ActorUserID != ownerID || event.ActorTokenID != nil) {
			t.Fatal("browser token mutation was not attributed to the ordinary Owner alone")
		}
		if kind == "api-token" && (event.ActorUserID != nil || event.ActorTokenID == nil || *event.ActorTokenID != event.SubjectTokenID) {
			t.Fatal("bearer use was not attributed to the exact presented token")
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatal("missing committed API-token audit")
	}
}

// Exercise replacement as two existing operations, not as an atomic rotate.
// Presentations stay in memory and are never included in test diagnostics.
func (console *firstOwnerConsole) replaceFixtureExportToken(ctx context.Context, pool *pgxpool.Pool, owner consoleAccount, ownerID string, export func(string) int) (string, string) {
	t := console.t
	t.Helper()
	const path = "/api/v1/access/api-tokens"
	const scope = apitoken.FleetConfigExport
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	mint := func(name string) *httptest.ResponseRecorder {
		return console.browserRequest(owner, http.MethodPost, path, `{"name":"`+name+`","scopes":["fleet-config:export"],"expiresAt":"`+expires.Format(time.RFC3339)+`"}`)
	}
	issue := func(name string) (apitoken.Token, string, [sha256.Size]byte) {
		t.Helper()
		response := mint(name)
		var grant struct {
			Token  apitoken.Token `json:"token"`
			Secret string         `json:"secret"`
		}
		if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &grant) != nil {
			t.Fatalf("%s mint: status=%d, want uncached issuance", name, response.Code)
		}
		presentation, prefixed := strings.CutPrefix(grant.Secret, "bmdm_")
		raw, err := base64.RawURLEncoding.DecodeString(presentation)
		if !prefixed || err != nil || len(raw) != sha256.Size || uuid.Validate(grant.Token.ID) != nil || grant.Token.CreatedByUserID != ownerID || grant.Token.Name != name || !grant.Token.ExpiresAt.Equal(expires) || len(grant.Token.Scopes) != 1 || grant.Token.Scopes[0] != scope {
			t.Fatalf("%s mint returned an invalid grant", name)
		}
		return grant.Token, grant.Secret, sha256.Sum256(append([]byte("brewmdm.api-token.v1\x00"), raw...))
	}
	old, oldSecret, oldDigest := issue("fixture export predecessor")
	revoke := func() *httptest.ResponseRecorder {
		// This route rejects Content-Type, even for an empty body.
		request := httptest.NewRequest(http.MethodDelete, firstOwnerOrigin+path+"/"+old.ID, nil)
		request.Header.Set("Origin", firstOwnerOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("X-CSRF-Token", owner.csrf.Value)
		request.AddCookie(owner.csrf)
		request.AddCookie(owner.session)
		return console.record(request)
	}
	endElevation := func(before string) {
		t.Helper()
		var state struct {
			ElevatedUntil json.RawMessage `json:"elevatedUntil"`
		}
		if status := console.call(owner, http.MethodPost, "/api/v1/session/step-up/end", "{}", &state); status != http.StatusOK || string(state.ElevatedUntil) != "null" {
			t.Fatalf("end elevation before %s: status=%d, want 200 with no open window", before, status)
		}
	}
	endElevation("replacement")
	const replacementName = "fixture export replacement"
	refused := mint(replacementName)
	var failure struct {
		Code string `json:"error"`
	}
	if refused.Code != http.StatusForbidden || json.Unmarshal(refused.Body.Bytes(), &failure) != nil || failure.Code != "step-up-required" {
		t.Fatalf("replacement mint without elevation: status=%d, want 403 step-up-required", refused.Code)
	}
	if status := export(oldSecret); status != http.StatusOK {
		t.Fatalf("predecessor export after refused mint: %d, want 200", status)
	}

	console.confirmIdentityProvider(owner, oidcOnlySubject)
	replacement, replacementSecret, replacementDigest := issue(replacementName)
	if replacement.ID == old.ID || replacementSecret == oldSecret {
		t.Fatal("replacement did not get independent token custody")
	}
	if status := export(oldSecret); status != http.StatusOK {
		t.Fatalf("predecessor export after replacement mint: %d, want 200 until explicit revoke", status)
	}
	if status := export(replacementSecret); status != http.StatusOK {
		t.Fatalf("replacement export before predecessor revoke: %d, want 200", status)
	}
	endElevation("predecessor revoke")
	if response := revoke(); response.Code != http.StatusNoContent || response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("predecessor revoke without elevation: status=%d, want uncached empty 204", response.Code)
	}
	if status := export(oldSecret); status != http.StatusUnauthorized {
		t.Fatalf("predecessor export after revoke: %d, want 401", status)
	}

	for _, check := range []struct {
		token   apitoken.Token
		digest  [sha256.Size]byte
		revoked bool
	}{
		{old, oldDigest, true},
		{replacement, replacementDigest, false},
	} {
		var custody bool
		if err := pool.QueryRow(ctx, `SELECT token_digest=$2 AND created_by_user_id=$3 AND
			CASE WHEN $4::boolean THEN revoked_at IS NOT NULL AND revoked_by_user_id IS NOT DISTINCT FROM created_by_user_id
			ELSE revoked_at IS NULL AND revoked_by_user_id IS NULL END
			FROM api_tokens WHERE id=$1`, check.token.ID, check.digest[:], ownerID, check.revoked).Scan(&custody); err != nil || !custody {
			t.Fatalf("%s: committed token custody did not match", check.token.Name)
		}
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE name=$1`, replacementName).Scan(&count); err != nil || count != 1 {
		t.Fatal("refused mint left a replacement row or accepted mint did not leave exactly one")
	}

	readCustody := func(readPath string) []byte {
		t.Helper()
		response := console.browserRequest(owner, http.MethodGet, readPath, "")
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("token custody read %s: %d, want uncached 200", readPath, response.Code)
		}
		body := response.Body.String()
		for _, secret := range []string{oldSecret, replacementSecret} {
			if strings.Contains(body, strings.TrimPrefix(secret, "bmdm_")) {
				t.Fatal("token presentation escaped its one-time response")
			}
		}
		for _, digest := range [][sha256.Size]byte{oldDigest, replacementDigest} {
			if strings.Contains(body, hex.EncodeToString(digest[:])) || strings.Contains(body, base64.StdEncoding.EncodeToString(digest[:])) || strings.Contains(body, base64.RawURLEncoding.EncodeToString(digest[:])) {
				t.Fatal("token digest escaped storage")
			}
		}
		return response.Body.Bytes()
	}
	var listed struct {
		Items []apitoken.Token `json:"items"`
	}
	if err := json.Unmarshal(readCustody(path), &listed); err != nil || len(listed.Items) != 2 {
		t.Fatal("token list did not return both custody records")
	}
	byID := map[string]apitoken.Token{}
	for _, token := range listed.Items {
		byID[token.ID] = token
	}
	oldRow, replacementRow := byID[old.ID], byID[replacement.ID]
	if oldRow.RevokedAt == nil || oldRow.RevokedByUserID == nil || *oldRow.RevokedByUserID != ownerID || replacementRow.ID == "" || replacementRow.RevokedAt != nil || replacementRow.RevokedByUserID != nil {
		t.Fatal("token list did not distinguish the revoked predecessor from the active replacement")
	}

	var ledger struct {
		Items []apitoken.AuditEvent `json:"items"`
	}
	if json.Unmarshal(readCustody("/api/v1/access/api-token-audit-events"), &ledger) != nil {
		t.Fatal("could not decode token custody audits")
	}
	type mutation struct{ subject, operation string }
	want := map[mutation]bool{{old.ID, "mint"}: true, {replacement.ID, "mint"}: true, {old.ID, "revoke"}: true}
	for _, event := range ledger.Items {
		if event.Operation != "mint" && event.Operation != "revoke" {
			continue
		}
		key := mutation{event.SubjectTokenID, event.Operation}
		if !want[key] || event.ActorKind != "browser-user" || event.ActorUserID == nil || *event.ActorUserID != ownerID || event.ActorTokenID != nil || event.ActorSCIMCredentialID != nil || len(event.Scopes) != 1 || event.Scopes[0] != scope {
			t.Fatal("unexpected token custody audit")
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatal("missing token custody audit")
	}
	return oldSecret, replacementSecret
}
