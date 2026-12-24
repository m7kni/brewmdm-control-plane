package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	operationtransport "github.com/m7kni/brewmdm-control-plane/internal/transport"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

const portalFixtureSubject = "staff-portal-fixture"
const portalAPI = "/api/v1/user-enrolment"
const portalFixtureCallbackPath = portalAPI + "/callback"
const portalFixtureRedirect = firstOwnerOrigin + portalFixtureCallbackPath

func linkPortalFixtureAccount(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	user := uuid.New()
	if _, err := pool.Exec(t.Context(), `INSERT INTO users(id,role,state) VALUES ($1,NULL,'active')`, user); err != nil {
		t.Fatal(err)
	}
	linked, err := pool.Exec(t.Context(), `INSERT INTO oidc_identities(connection_id,issuer,subject,user_id)
		SELECT id,issuer,$1,$2 FROM oidc_connections WHERE state='active'`, portalFixtureSubject, user)
	if err != nil || linked.RowsAffected() != 1 {
		t.Fatalf("link portal identity: %v", err)
	}
}

func portalFixtureSignIn(console *firstOwnerConsole) *httptest.ResponseRecorder {
	console.t.Helper()
	start := console.navigate(portalAPI+"/sign-in", "same-origin")
	cookies := start.Result().Cookies()
	if start.Code != http.StatusSeeOther || len(cookies) != 1 {
		console.t.Fatalf("portal sign-in start = %d, cookies %d", start.Code, len(cookies))
	}
	return console.navigate(console.providerCallbackPath(portalFixtureSubject, start.Header().Get("Location"), portalFixtureRedirect), "cross-site", cookies[0])
}

func TestServingPortalDistinguishesRefusalFromFailure(t *testing.T) {
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL))
	linkPortalFixtureAccount(t, pool)

	check := func(label, subject string, want oidc.EnrolmentOutcome) {
		t.Helper()
		start := console.navigate(portalAPI+"/sign-in", "same-origin")
		attempt := start.Result().Cookies()
		if start.Code != http.StatusSeeOther || len(attempt) != 1 {
			t.Fatalf("%s: sign-in start = %d, cookies %d", label, start.Code, len(attempt))
		}
		callback := console.navigate(console.providerCallbackPath(subject, start.Header().Get("Location"), portalFixtureRedirect), "cross-site", attempt[0])
		location := callback.Header().Get("Location")
		if callback.Code != http.StatusSeeOther || location != "/enrol?result="+string(want) ||
			callback.Header().Get("Cache-Control") != "no-store" || callback.Body.Len() != 0 {
			t.Errorf("%s: callback status %d, failure redirect %t; want 303 with only result=%s", label, callback.Code, location == "/enrol?result=failed", want)
		}
		cookies := callback.Result().Cookies()
		wantCookies := 1 // Clear just the attempt cookie on refusal or failure.
		if want == oidc.EnrolmentSignedIn {
			wantCookies++
			fixtureCookie(t, callback, oidc.EnrolmentSessionCookie)
		}
		if len(cookies) != wantCookies || fixtureCookie(t, callback, attempt[0].Name).MaxAge >= 0 {
			t.Errorf("%s: callback did not clear the attempt or set only the expected cookies", label)
		}
	}
	check("active", portalFixtureSubject, oidc.EnrolmentSignedIn)
	disabled, err := pool.Exec(ctx, `UPDATE users SET state = 'disabled', disabled_at = clock_timestamp()
		WHERE id = (SELECT user_id FROM oidc_identities WHERE subject = $1)`, portalFixtureSubject)
	if err != nil || disabled.RowsAffected() != 1 {
		t.Fatal("could not disable the fixture user")
	}
	check("inactive", portalFixtureSubject, oidc.EnrolmentRefused)
	check("reserved", oidcOnlySubject, oidc.EnrolmentRefused)
	check("unknown", "unknown-portal-fixture", oidc.EnrolmentFailed)
	idp.nowUnix.Store(1)
	check("unverified reserved subject", oidcOnlySubject, oidc.EnrolmentFailed)

	var admitted, inactive, unknown, verificationFailed int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type = $1),
		count(*) FILTER (WHERE event_type = $2 AND data->>'reason' = 'user-inactive'),
		count(*) FILTER (WHERE event_type = $2 AND data->>'reason' = 'user-unknown'),
		count(*) FILTER (WHERE event_type = $2 AND data->>'reason' = 'verification-failed') FROM audit_events`,
		string(audit.UserEnrolmentSignedIn), string(audit.UserEnrolmentRefused)).Scan(&admitted, &inactive, &unknown, &verificationFailed); err != nil {
		t.Fatal("could not read the portal audit counts")
	}
	if admitted != 1 || inactive != 1 || unknown != 2 || verificationFailed != 1 {
		t.Errorf("portal audit: admitted %d, inactive %d, unknown %d, verification failed %d", admitted, inactive, unknown, verificationFailed)
	}
	var portalSessions, consoleSessions int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM user_enrolment_sign_ins), (SELECT count(*) FROM sessions)`).Scan(&portalSessions, &consoleSessions); err != nil {
		t.Fatal("could not read fixture session counts")
	}
	if portalSessions != 1 || consoleSessions != 0 {
		t.Errorf("portal minted %d portal sessions and %d console sessions, want one portal session only", portalSessions, consoleSessions)
	}
}

func TestServingPortalDedicatedCallbackKeepsAttemptPurposesSeparate(t *testing.T) {
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL))
	linkPortalFixtureAccount(t, pool)

	assertRefused := func(callbackPath string, cookie *http.Cookie, wantLocation string) {
		t.Helper()
		response := console.navigate(callbackPath, "cross-site", cookie)
		cookies := response.Result().Cookies()
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != wantLocation ||
			len(cookies) != 1 || cookies[0].Name != cookie.Name || cookies[0].MaxAge >= 0 {
			t.Fatalf("wrong-purpose callback status %d, want refusal that clears only the attempt cookie", response.Code)
		}
	}
	refuseAsPortal := func(callbackPath, correlation string) {
		t.Helper()
		callback, err := url.Parse(callbackPath)
		if err != nil || callback.Query().Get("state") == "" {
			t.Fatal("the synthetic provider did not return a state")
		}
		// Use a portal-shaped cookie for this state and send it to the portal.
		// The claim, not just the cookie lookup, must refuse.
		digest := sha256.Sum256([]byte("brewmdm.oidc-enrolment-cookie/v1\x00" + callback.Query().Get("state")))
		cookie := &http.Cookie{Name: "__Host-brewmdm-oidc-enrol-" + hex.EncodeToString(digest[:8]), Value: correlation} // #nosec G124 -- only a synthetic request Cookie header.
		assertRefused(portalFixtureCallbackPath+"?"+callback.RawQuery, cookie, "/enrol?result=failed")
	}

	portalStart := console.navigate(portalAPI+"/sign-in", "same-origin")
	portalCookies := portalStart.Result().Cookies()
	if portalStart.Code != http.StatusSeeOther || len(portalCookies) != 1 {
		t.Fatalf("portal sign-in did not start: %d", portalStart.Code)
	}
	portalPath := console.providerCallbackPath(portalFixtureSubject, portalStart.Header().Get("Location"), portalFixtureRedirect)
	previousPath := strings.Replace(portalPath, portalFixtureCallbackPath, "/api/v1/auth/oidc/callback", 1)
	if old := console.navigate(previousPath, "cross-site", portalCookies[0]); old.Code != http.StatusUnauthorized || old.Header().Get("Location") != "" {
		t.Fatalf("the old callback still dispatched portal sign-in: %d", old.Code)
	}
	const consoleCorrelation = "__Host-brewmdm-oidc-correlation"
	// Even under the console cookie name, portal correlation cannot sign in.
	assertRefused(previousPath, &http.Cookie{Name: consoleCorrelation, Value: portalCookies[0].Value}, "/sign-in/error#") // #nosec G124 -- only a synthetic request Cookie header.

	for _, origin := range []string{"https://other.example.test", firstOwnerOrigin + ":444", "http://control.example.test"} {
		for _, probe := range []struct{ path, site string }{{portalAPI + "/sign-in", "same-origin"}, {portalPath, "cross-site"}} {
			wrongOrigin := httptest.NewRequest(http.MethodGet, origin+probe.path, nil)
			wrongOrigin.Header.Set("Sec-Fetch-Site", probe.site)
			wrongOrigin.Header.Set("Sec-Fetch-Mode", "navigate")
			wrongOrigin.Header.Set("Sec-Fetch-Dest", "document")
			wrongOrigin.Header.Set("X-Forwarded-Host", "control.example.test")
			wrongOrigin.AddCookie(portalCookies[0])
			if denied := console.record(wrongOrigin); denied.Code != http.StatusBadRequest || denied.Header().Get("Location") != "" || len(denied.Result().Cookies()) != 0 {
				t.Fatalf("a portal navigation at the wrong origin was not refused: %d", denied.Code)
			}
		}
	}
	foreignOrigin := httptest.NewRequest(http.MethodGet, firstOwnerOrigin+portalPath, nil)
	foreignOrigin.Header.Set("Sec-Fetch-Site", "cross-site")
	foreignOrigin.Header.Set("Sec-Fetch-Mode", "navigate")
	foreignOrigin.Header.Set("Sec-Fetch-Dest", "document")
	foreignOrigin.Header.Set("Origin", "https://other.example.test")
	foreignOrigin.AddCookie(portalCookies[0])
	if denied := console.record(foreignOrigin); denied.Code != http.StatusSeeOther || denied.Header().Get("Location") != "/enrol?result=failed" {
		t.Fatalf("a callback with a foreign origin was not refused: %d", denied.Code)
	}
	// Reuse the very same provider response. A claim or token exchange on the
	// wrong path would have spent the attempt or the fixture's one-use code.
	portal := console.navigate(portalPath, "cross-site", portalCookies[0])
	if portal.Code != http.StatusSeeOther || portal.Header().Get("Location") != "/enrol?result=signed-in" {
		t.Fatalf("right-purpose portal callback did not complete: %d", portal.Code)
	}
	fixtureCookie(t, portal, oidc.EnrolmentSessionCookie)

	consoleStart := console.navigate("/api/v1/auth/oidc/start", "same-origin")
	consoleAttempt := fixtureCookie(t, consoleStart, consoleCorrelation)
	consolePath := console.providerCallbackPath(oidcOnlySubject, consoleStart.Header().Get("Location"), firstOwnerRedirect)
	refuseAsPortal(consolePath, consoleAttempt.Value)
	signIn := console.navigate(consolePath, "cross-site", consoleAttempt)
	if signIn.Code != http.StatusSeeOther || signIn.Header().Get("Location") != "/" {
		t.Fatalf("right-purpose console sign-in did not complete: %d", signIn.Code)
	}
	owner := consoleAccount{session: fixtureCookie(t, signIn, "__Host-brewmdm-session"), csrf: fixtureCookie(t, signIn, "__Host-brewmdm-csrf")}
	if status := console.call(owner, http.MethodPost, "/api/v1/session/step-up/end", "{}", nil); status != http.StatusOK {
		t.Fatalf("end the initial console elevation: %d", status)
	}
	readProof := func() (string, time.Time) {
		t.Helper()
		var sessionID string
		var freshAt time.Time
		if err := pool.QueryRow(ctx, `SELECT id::text, fresh_at FROM sessions WHERE revoked_at IS NULL`).Scan(&sessionID, &freshAt); err != nil {
			t.Fatalf("read console session proof: %v", err)
		}
		return sessionID, freshAt
	}
	beforeID, beforeProof := readProof()
	stepUp := console.browserRequest(owner, http.MethodPost, "/api/v1/session/step-up/identity-provider/start", "{}")
	var start struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	stepUpCookies := stepUp.Result().Cookies()
	if stepUp.Code != http.StatusOK || len(stepUpCookies) != 1 || json.Unmarshal(stepUp.Body.Bytes(), &start) != nil {
		t.Fatalf("console step-up did not start: %d", stepUp.Code)
	}
	_, stepUpCorrelation, ok := strings.Cut(stepUpCookies[0].Value, ".")
	if !ok || stepUpCorrelation == "" {
		t.Fatal("step-up callback cookie did not carry correlation")
	}
	stepUpPath := console.providerCallbackPath(oidcOnlySubject, start.AuthorizationURL, firstOwnerRedirect)
	refuseAsPortal(stepUpPath, stepUpCorrelation)
	if id, fresh := readProof(); id != beforeID || !fresh.Equal(beforeProof) {
		t.Fatal("a step-up at the portal callback changed the console session or proof")
	}
	confirmed := console.navigate(stepUpPath, "cross-site", stepUpCookies[0])
	if confirmed.Code != http.StatusSeeOther || confirmed.Header().Get("Location") != "/step-up/complete?result=confirmed" {
		t.Fatalf("right-purpose step-up did not complete: %d", confirmed.Code)
	}
	if id, fresh := readProof(); id != beforeID || !fresh.After(beforeProof) {
		t.Fatal("the console callback did not confirm the existing session")
	}

	var portalSessions, consoleSessions int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM user_enrolment_sign_ins), (SELECT count(*) FROM sessions)`).Scan(&portalSessions, &consoleSessions); err != nil {
		t.Fatalf("read session counts: %v", err)
	}
	if portalSessions != 1 || consoleSessions != 1 {
		t.Fatalf("got %d portal sessions and %d console sessions, want one each", portalSessions, consoleSessions)
	}
}

func TestServingPortalUsesTheOwnerGroupLimit(t *testing.T) {
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	pool := harness.ApplicationPool()
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(routes *httpapi.RouterConfig) {
		sessions := routes.BrowserSessions
		reports, err := httpapi.NewReportBrowserSessions(sessions, pool)
		if err != nil {
			t.Fatal(err)
		}
		auditReads, err := auditexport.NewService(pool)
		if err != nil {
			t.Fatal(err)
		}
		limits, err := adminapi.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		appender := audit.NewPostgresAppender()
		routes.AuditExport = &httpapi.AuditExportRoutesConfig{Sessions: reports, Service: auditReads, ExpectedOrigin: firstOwnerOrigin}
		routes.OwnerWaveTwo = &httpapi.OwnerWaveTwoRoutesConfig{
			Sessions: sessions, Reads: ownerread.NewService(pool, limits.PageItems, limits.ResponseBytes),
			Activation: policy.NewService(pool, nil, appender), Compliance: compliance.NewService(pool, appender),
			ExpectedOrigin: firstOwnerOrigin, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		}
	})
	owner := console.signIn(oidcOnlySubject)
	linkPortalFixtureAccount(t, pool)

	assertPage := func(account consoleAccount, signedIn bool, contact map[string]string) {
		t.Helper()
		response := console.browserRequest(account, http.MethodGet, portalAPI, "")
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("enrolment status = %d, cache %q", response.Code, response.Header().Get("Cache-Control"))
		}
		// This is the entire portal response, not a subset that would silently
		// ignore an added provider, person or console role field.
		var state struct {
			SchemaVersion              int
			Open, SignedIn             bool
			Organisation               map[string]string
			ExpiresAt                  *time.Time
			Profile, Agent             struct{ Offered, Issued bool }
			ProfileEnrolled            bool
			ProfileExpired             bool
			AgentVersion               *string
			AgentAdministratorDelivery bool
		}
		decoder := json.NewDecoder(response.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&state); err != nil {
			t.Fatal("invalid or unexpected field in the portal response")
		}
		if state.SchemaVersion != 1 || !state.Open || state.SignedIn != signedIn || (state.ExpiresAt != nil) != signedIn {
			t.Fatalf("portal page has the wrong session state; want open, signed in = %t", signedIn)
		}
		if state.Organisation == nil || !maps.Equal(state.Organisation, contact) {
			t.Fatalf("portal contact differs from the saved fields or did not omit unset fields; want %d fields, got %d", len(contact), len(state.Organisation))
		}
		if !signedIn && (state.Profile.Offered || state.Profile.Issued || state.ProfileEnrolled || state.ProfileExpired || state.Agent.Offered || state.Agent.Issued || state.AgentVersion != nil || state.AgentAdministratorDelivery) {
			t.Fatal("signed-out portal returned enrolment offers or progress")
		}
	}
	save := func(key, mutation string) {
		t.Helper()
		if status := console.call(owner, http.MethodPut, "/api/v1/settings/runtime/"+key, mutation, nil); status != http.StatusOK {
			t.Fatalf("save %s = %d", key, status)
		}
	}

	admitted := portalFixtureSignIn(console)
	if admitted.Code != http.StatusSeeOther || admitted.Header().Get("Location") != "/enrol?result=signed-in" {
		t.Fatalf("portal callback = %d, did not return to the signed-in page", admitted.Code)
	}
	portal := consoleAccount{session: fixtureCookie(t, admitted, oidc.EnrolmentSessionCookie)}
	for _, cookie := range admitted.Result().Cookies() {
		if cookie.Name == "__Host-brewmdm-session" || cookie.Name == "__Host-brewmdm-csrf" {
			t.Fatal("portal minted a console credential")
		}
	}
	if response := console.browserRequest(portal, http.MethodGet, "/api/v1/session", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"authenticated":false`) {
		t.Fatal("portal session reached the console")
	}
	for _, path := range []string{"/api/v1/devices", "/api/v1/audit-events/timeline"} {
		if status := console.call(owner, http.MethodGet, path, "", nil); status != http.StatusOK {
			t.Fatalf("Owner read %s = %d, want 200", path, status)
		}
		if status := console.call(portal, http.MethodGet, path, "", nil); status != http.StatusUnauthorized {
			t.Errorf("portal session read %s = %d, want 401", path, status)
		}
	}
	assertPage(portal, true, nil)
	fixture, err := os.ReadFile("../../internal/runtimesettings/testdata/organisation-values.v1.json")
	if err != nil {
		t.Fatal("could not load the synthetic contact vectors")
	}
	var vectors struct {
		Name, SupportEmail, SupportPhone, SupportLink struct{ Accepted []string }
	}
	if err := json.Unmarshal(fixture, &vectors); err != nil || len(vectors.Name.Accepted) < 2 || len(vectors.SupportEmail.Accepted) == 0 || len(vectors.SupportPhone.Accepted) == 0 || len(vectors.SupportLink.Accepted) == 0 {
		t.Fatal("synthetic contact vectors are incomplete")
	}
	contact := map[string]string{}
	for _, item := range []struct{ setting, field, value string }{
		{runtimesettings.OrganisationDisplayName.Key(), "displayName", vectors.Name.Accepted[0]},
		{runtimesettings.OrganisationHelpDeskName.Key(), "helpDeskName", vectors.Name.Accepted[1]},
		{runtimesettings.OrganisationSupportEmail.Key(), "supportEmail", vectors.SupportEmail.Accepted[0]},
		{runtimesettings.OrganisationSupportPhone.Key(), "supportPhone", vectors.SupportPhone.Accepted[0]},
		{runtimesettings.OrganisationSupportLink.Key(), "supportLink", vectors.SupportLink.Accepted[0]},
	} {
		value, err := json.Marshal(item.value)
		if err != nil {
			t.Fatal("could not encode synthetic contact")
		}
		save(item.setting, `{"value":`+string(value)+`,"expectedRevision":0}`)
		contact[item.field] = item.value
		assertPage(portal, true, contact)
	}
	assertPage(owner, false, nil) // A console credential is not a portal credential.
	assertPage(consoleAccount{}, false, nil)
	save(runtimesettings.OrganisationSupportEmail.Key(), `{"value":"","expectedRevision":1}`)
	delete(contact, "supportEmail")
	assertPage(portal, true, contact)

	save(runtimesettings.EnrolmentPageSCIMGroups.Key(), `{"value":["mac-enrolment-fixture"],"expectedRevision":0}`)
	assertPage(portal, false, nil)
	denied := portalFixtureSignIn(console)
	if denied.Code != http.StatusSeeOther || denied.Header().Get("Location") != "/enrol?result=refused" {
		t.Fatalf("restricted callback = %d, did not return a refusal", denied.Code)
	}
	for _, cookie := range denied.Result().Cookies() {
		if cookie.Name == oidc.EnrolmentSessionCookie {
			t.Fatal("restricted identity received a portal session")
		}
	}
	var grants, refusals int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type=$1),
		count(*) FILTER (WHERE event_type=$2 AND data->>'reason'='group-not-allowed') FROM audit_events`,
		string(audit.UserEnrolmentSignedIn), string(audit.UserEnrolmentRefused)).Scan(&grants, &refusals); err != nil || grants != 1 || refusals != 1 {
		t.Fatalf("portal audit: grants %d, refusals %d, error %v", grants, refusals, err)
	}
	// Remove the group limit first so the deactivation alone gates the read.
	save(runtimesettings.EnrolmentPageSCIMGroups.Key(), `{"value":[],"expectedRevision":1}`)
	assertPage(portal, true, contact)
	disabled, err := pool.Exec(ctx, `UPDATE users SET state = 'disabled', disabled_at = clock_timestamp()
		WHERE id = (SELECT user_id FROM oidc_identities WHERE subject = $1)`, portalFixtureSubject)
	if err != nil || disabled.RowsAffected() != 1 {
		t.Fatal("could not disable the fixture user")
	}
	assertPage(portal, false, nil)

	var canDelete, canExtend bool
	if err := pool.QueryRow(ctx, `SELECT has_table_privilege('user_enrolment_sign_ins','DELETE'),
		has_column_privilege('user_enrolment_sign_ins','expires_at','UPDATE')`).Scan(&canDelete, &canExtend); err != nil || canDelete || canExtend {
		t.Fatalf("portal storage granted deletion (%t) or expiry changes (%t): %v", canDelete, canExtend, err)
	}
}

func TestServingValidationFailureLeavesAgentOriginUnbound(t *testing.T) {
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	pool, migration := harness.ApplicationPool(), harness.MigrationPool()
	if err := appschema.BindPublicOrigin(ctx, migration, firstOwnerOrigin); err != nil {
		t.Fatal(err)
	}
	idp := newFixtureIdentityProvider(t)
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL))
	process := servingOriginFixtureConfig(t, migration, splitDeviceOrigin)
	services := console.waveFour.oidcOnlyServices
	routes := httpapi.RouterConfig{
		ReleaseVersion: "fixture", Ready: readyStub{}, BrowserSessions: auth.NewStore(pool, audit.NewPostgresAppender()),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	badHost, noRelease, noOIDC := process, routes, services
	badHost.MDM = &config.MDMConfig{DeviceOrigin: splitDeviceOrigin + "/"}
	noRelease.ReleaseVersion = ""
	noOIDC.oidc = nil
	for _, tc := range []struct {
		name, message string
		process       config.Config
		routes        httpapi.RouterConfig
		services      oidcOnlyServices
	}{
		// Leave portal and router inputs valid so only the final host gate refuses.
		{"final-handler", "device origin is invalid", badHost, routes, services},
		{"portal", oidc.ErrUnavailable.Error(), process, routes, noOIDC},
		{"router", "release version is required", process, noRelease, services},
	} {
		if !t.Run(tc.name, func(t *testing.T) {
			server, _, err := bindAndAssembleServingServer(t.Context(), tc.process, pool, tc.routes, tc.services, servingPortalSources{}, nil)
			if server != nil || err == nil || err.Error() != tc.message {
				t.Fatalf("start returned server %t, error %v; want no server and %q", server != nil, err, tc.message)
			}
			var persisted *string
			if err := pool.QueryRow(t.Context(), `SELECT agent_origin FROM brewmdm_instance_identity WHERE singleton`).Scan(&persisted); err != nil {
				t.Fatal(err)
			}
			if persisted != nil {
				t.Fatalf("failed startup persisted agent origin %q; want SQL NULL", *persisted)
			}
		}) {
			return
		}
	}
	// A corrected first start can still choose a different origin and serve.
	process.MDM = nil
	server, bound, err := bindAndAssembleServingServer(ctx, process, pool, routes, services, servingPortalSources{}, nil)
	if err != nil || server == nil || bound != firstOwnerOrigin {
		t.Fatalf("corrected startup returned server %t, bound %q, error %v", server != nil, bound, err)
	}
	var persisted string
	if err := pool.QueryRow(ctx, `SELECT agent_origin FROM brewmdm_instance_identity WHERE singleton`).Scan(&persisted); err != nil || persisted != firstOwnerOrigin {
		t.Fatalf("corrected startup persisted %q, error %v; want %q", persisted, err, firstOwnerOrigin)
	}
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, firstOwnerOrigin+"/healthz", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("corrected server health = %d, want 200", response.Code)
	}
}

func servingOriginFixtureConfig(t *testing.T, migration *pgxpool.Pool, deviceOrigin string) config.Config {
	t.Helper()
	cfg := migration.Config().ConnConfig
	authority, err := url.Parse(cfg.ConnString())
	if err != nil {
		t.Fatal("parse fixture migration authority")
	}
	authority.User = url.UserPassword(cfg.User, cfg.Password)
	return config.Config{
		PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{DeviceOrigin: deviceOrigin},
		MigrationDatabaseURL: authority.String(), MigrationApplyTimeout: 2 * time.Minute,
	}
}

func TestServingPortalUsesPersistedAgentOrigin(t *testing.T) {
	const deviceOrigin = "https://devices.example.test"
	for _, tc := range []struct{ name, wantOrigin string }{
		{"console-bound", firstOwnerOrigin},
		{"device-bound", deviceOrigin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			harness := startLedgerSchemaHarness(t)
			pool, migration := harness.ApplicationPool(), harness.MigrationPool()
			idp := newFixtureIdentityProvider(t)
			idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
			console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL))
			owner := console.signIn(oidcOnlySubject)
			if status := console.call(owner, http.MethodPut, "/api/v1/settings/runtime/"+runtimesettings.OrganisationSupportEmail.Key(), `{"value":"help@example.test","expectedRevision":0}`, nil); status != http.StatusOK {
				t.Fatalf("save contact = %d", status)
			}
			linkPortalFixtureAccount(t, pool)
			if err := appschema.BindPublicOrigin(ctx, migration, firstOwnerOrigin); err != nil {
				t.Fatal(err)
			}
			first := config.Config{PublicOrigin: firstOwnerOrigin}
			if tc.wantOrigin == deviceOrigin {
				first.MDM = &config.MDMConfig{DeviceOrigin: deviceOrigin}
			}
			if _, err := selectServingAgentOrigin(ctx, migration, first, nil); err != nil {
				t.Fatal(err)
			}
			// Both restarts now have the same MDM device origin configured.
			// Only the persisted agent origin differs.
			process := servingOriginFixtureConfig(t, migration, deviceOrigin)
			appender := audit.NewPostgresAppender()
			authorizer, err := endpoint.NewPreauthorizedEnrollmentService(pool, appender, 7, bytes.Repeat([]byte{0x4d}, sha256.Size))
			if err != nil {
				t.Fatal(err)
			}
			packages := &portalFixturePackages{}
			operations := &operationtransport.Config{
				Resolver: splitTestResolver{}, Service: &splitTestOffers{}, TrustDevice: func(context.Context, string) {},
			}
			routes := httpapi.RouterConfig{
				ReleaseVersion: "fixture", Ready: readyStub{}, BrowserSessions: auth.NewStore(pool, appender), AgentOperations: operations,
				Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			server, bound, err := bindAndAssembleServingServer(ctx, process, pool, routes, console.waveFour.oidcOnlyServices, servingPortalSources{
				profiles: portalFixtureProfiles{}, authorizer: authorizer, packages: packages,
			}, nil)
			if err != nil || bound != tc.wantOrigin {
				t.Fatalf("bound origin = %q, error %v", bound, err)
			}
			console.handler = server.Handler
			for _, origin := range []string{firstOwnerOrigin, deviceOrigin} {
				want := http.StatusNotFound
				if origin == tc.wantOrigin {
					want = http.StatusUnauthorized
				}
				for _, suffix := range []string{"query", "receipts"} {
					req := httptest.NewRequest(http.MethodPost, origin+"/agent/v1/notices/"+suffix, nil)
					req.Header.Set("Content-Type", "application/json")
					if response := console.record(req); response.Code != want {
						t.Fatalf("notice %s at %s = %d, want %d", suffix, origin, response.Code, want)
					}
				}
			}
			wantPoll := http.StatusNotFound
			if tc.wantOrigin == deviceOrigin {
				wantPoll = http.StatusUnauthorized
			}
			if response := console.record(httptest.NewRequest(http.MethodPost, deviceOrigin+"/agent/v1/operations/poll", nil)); response.Code != wantPoll {
				t.Fatalf("device origin poll = %d, want %d", response.Code, wantPoll)
			}
			// The device listener has neither the portal nor its callback.
			for _, path := range []string{portalAPI, portalFixtureCallbackPath} {
				if response := console.record(httptest.NewRequest(http.MethodGet, deviceOrigin+path, nil)); response.Code != http.StatusNotFound {
					t.Fatalf("device origin served %s: %d", path, response.Code)
				}
			}
			admitted := portalFixtureSignIn(console)
			if admitted.Code != http.StatusSeeOther || admitted.Header().Get("Location") != "/enrol?result=signed-in" {
				t.Fatalf("portal callback = %d", admitted.Code)
			}
			portal := consoleAccount{session: fixtureCookie(t, admitted, oidc.EnrolmentSessionCookie)}
			type pageState struct {
				SignedIn                   bool
				Organisation               struct{ SupportEmail string }
				Profile, Agent             struct{ Offered, Issued bool }
				AgentVersion               *string
				AgentAdministratorDelivery bool
			}
			var state pageState
			if status := console.call(portal, http.MethodGet, portalAPI, "", &state); status != http.StatusOK || !state.SignedIn || !state.Profile.Offered || state.Organisation.SupportEmail != "help@example.test" {
				t.Fatalf("signed-in profile and contact unavailable: HTTP %d", status)
			}
			if bound == firstOwnerOrigin {
				packages.err = update.ErrUnavailable
				var partial pageState
				if status := console.call(portal, http.MethodGet, portalAPI, "", &partial); status != http.StatusOK {
					t.Fatalf("unavailable agent release hid the Mac profile page: HTTP %d, want 200", status)
				}
				if !partial.SignedIn || !partial.Profile.Offered || partial.Profile.Issued || partial.Organisation.SupportEmail != "help@example.test" {
					t.Fatal("the signed-in page lost its unused profile offer or saved support contact")
				}
				if partial.Agent.Offered || partial.Agent.Issued || partial.AgentVersion != nil || partial.AgentAdministratorDelivery {
					t.Fatal("the signed-in page offered unavailable agent material or a split-origin handoff")
				}
			}
			if response := console.browserRequest(portal, http.MethodPost, portalAPI+"/profile", ""); response.Code != http.StatusOK || response.Body.String() != "fixture profile" {
				t.Fatalf("profile download = %d", response.Code)
			}
			packages.err = nil
			if bound == deviceOrigin {
				assertServingPortalProfileProgress(t, console, migration, portal)
				if state.Agent.Offered || state.Agent.Issued || state.AgentVersion != nil || !state.AgentAdministratorDelivery {
					t.Error("split portal should show administrator guidance without agent offers")
				}
				for _, download := range []struct{ method, path string }{{http.MethodGet, "/agent-package"}, {http.MethodPost, "/agent-setup"}} {
					if response := console.browserRequest(portal, download.method, portalAPI+download.path, ""); response.Code != http.StatusNotFound {
						t.Errorf("split portal %s = %d, want 404", download.path, response.Code)
					}
				}
				var authorisations int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE user_sign_in_id IS NOT NULL`).Scan(&authorisations); err != nil || authorisations != 0 || packages.reads != 0 {
					t.Fatalf("split portal queried packages or minted authorisations: reads %d, mints %d, error %v", packages.reads, authorisations, err)
				}
				return
			}
			if !state.Agent.Offered || state.AgentVersion == nil || *state.AgentVersion != "1.2.3" || state.AgentAdministratorDelivery {
				t.Fatal("console-bound portal did not offer the fixture agent package")
			}
			t.Run("audit-agent-download-refusals", func(t *testing.T) {
				defer func() { packages.err = nil }()
				for i, attempt := range []struct {
					method, path string
					err          error
					status       int
				}{
					{http.MethodGet, "/agent-package", update.ErrNotFound, http.StatusNotFound},
					{http.MethodPost, "/agent-setup", update.ErrNotFound, http.StatusNotFound},
					{http.MethodGet, "/agent-package", update.ErrUnavailable, http.StatusServiceUnavailable},
				} {
					// A release can disappear or fail to open after the page offers it.
					packages.err = attempt.err
					response := console.browserRequest(portal, attempt.method, portalAPI+attempt.path, "")
					if response.Code != attempt.status || response.Header().Get("Content-Disposition") != "" {
						t.Fatalf("%s returned HTTP %d, want %d without an attachment", attempt.path, response.Code, attempt.status)
					}
					var refusals int
					err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events AS event
						JOIN oidc_identities AS identity ON identity.user_id = event.actor_user_id
						WHERE identity.subject = $1 AND event.subject_id = identity.user_id AND event.event_type = $2
						AND event.data = '{"schemaVersion":1,"stage":"agent","reason":"unavailable"}'::jsonb`,
						portalFixtureSubject, string(audit.UserEnrolmentRefused)).Scan(&refusals)
					if err != nil || refusals != i+1 {
						t.Fatalf("%s: attributed agent download refusal audits = %d, want %d (query error: %v)", attempt.path, refusals, i+1, err)
					}
				}
			})
			t.Run("audit-agent-setup-expiry", func(t *testing.T) {
				admitted := portalFixtureSignIn(console)
				if admitted.Code != http.StatusSeeOther || admitted.Header().Get("Location") != "/enrol?result=signed-in" {
					t.Fatalf("fresh portal callback = %d", admitted.Code)
				}
				expiring := consoleAccount{session: fixtureCookie(t, admitted, oidc.EnrolmentSessionCookie)}
				// Only the earlier sign-in has issued a profile. Shorten the fresh
				// sign-in in the fixture DB, then wait at the package boundary.
				var signIn, user uuid.UUID
				var deadline time.Time
				if err := migration.QueryRow(ctx, `UPDATE user_enrolment_sign_ins
					SET expires_at = clock_timestamp() + interval '5 seconds'
					WHERE profile_issued_at IS NULL RETURNING id, user_id, expires_at`).Scan(&signIn, &user, &deadline); err != nil {
					t.Fatal(err)
				}
				waited := false
				packages.beforeInstall = func(ctx context.Context, tx pgx.Tx) error {
					_, err := tx.Exec(ctx, `SELECT pg_sleep_until($1::timestamptz)`, deadline)
					waited = err == nil
					return err
				}
				defer func() { packages.beforeInstall = nil }()
				response := console.browserRequest(expiring, http.MethodPost, portalAPI+"/agent-setup", "")
				if !waited || response.Code != http.StatusUnauthorized || response.Header().Get("Content-Disposition") != "" {
					t.Fatalf("setup expiry: reached package wait %t, HTTP %d, attachment %t; want wait then 401 without an attachment",
						waited, response.Code, response.Header().Get("Content-Disposition") != "")
				}
				var authorisations int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE user_sign_in_id = $1`, signIn).Scan(&authorisations); err != nil || authorisations != 0 {
					t.Fatalf("expired setup authorisations = %d, want 0 (query error: %v)", authorisations, err)
				}
				var refusals, attributed int
				if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE actor_user_id = $2
					AND subject_id = $2 AND actor_device_id IS NULL
					AND data = '{"schemaVersion":1,"stage":"agent","reason":"unavailable"}'::jsonb)
					FROM audit_events WHERE event_type = $1 AND occurred_at >= $3`,
					string(audit.UserEnrolmentRefused), user, deadline).Scan(&refusals, &attributed); err != nil || refusals != 1 || attributed != 1 {
					t.Fatalf("expired setup refusal audits = %d total, %d attributed and redacted; want 1 of each (query error: %v)", refusals, attributed, err)
				}
			})
			if response := console.browserRequest(portal, http.MethodGet, portalAPI+"/agent-package", ""); response.Code != http.StatusOK || response.Body.String() != portalFixturePackage {
				t.Fatalf("console-bound package = %d", response.Code)
			}
			if response := console.browserRequest(portal, http.MethodPost, portalAPI+"/agent-setup", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), bound) || strings.Contains(response.Body.String(), deviceOrigin) {
				t.Fatalf("console-bound setup did not use the persisted agent origin: HTTP %d", response.Code)
			}
		})
	}
}

// Use the real signed-in route and issued profile. The fixture writes the
// postimages of SCEP, Authenticate and TokenUpdate; it does not exercise Apple's wire.
func assertServingPortalProfileProgress(t *testing.T, console *firstOwnerConsole, pool *pgxpool.Pool, portal consoleAccount) {
	t.Helper()
	read := func(account consoleAccount, enrolled, expired bool) {
		t.Helper()
		var state struct {
			SignedIn        bool
			ProfileEnrolled bool
			ProfileExpired  bool
		}
		if status := console.call(account, http.MethodGet, portalAPI, "", &state); status != http.StatusOK || !state.SignedIn || state.ProfileEnrolled != enrolled || state.ProfileExpired != expired {
			t.Fatalf("read profile progress: HTTP %d, state %+v, want signed in, enrolled=%t and expired=%t", status, state, enrolled, expired)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	var challenge []byte
	if err := pool.QueryRow(t.Context(), `SELECT profile_challenge_sha256 FROM user_enrolment_sign_ins WHERE profile_challenge_sha256 IS NOT NULL`).Scan(&challenge); err != nil {
		t.Fatal(err)
	}
	associate := func(channel string) {
		t.Helper()
		certificate := []byte(channel)
		digest := sha256.Sum256(certificate)
		exec(`INSERT INTO mdm_devices (device_channel_id, platform, model_family) VALUES ($1, 'macos', 'Mac')`, channel)
		exec(`INSERT INTO mdm_scep_identities (certificate_sha256, certificate_der, expires_at, device_channel_id)
			VALUES ($1, $2, clock_timestamp()+interval '1 hour', $3)`, digest[:], certificate, channel)
		exec(`INSERT INTO mdm_issued_profile_identities (certificate_sha256, challenge_sha256)
			VALUES ($1, $2)`, digest[:], challenge)
		exec(`INSERT INTO mdm_certificate_auth_associations (device_channel_id, certificate_sha256)
			VALUES ($1, $2)`, channel, digest[:])
	}
	read(portal, false, false) // Downloading is not installation.
	if status := console.call(portal, http.MethodPost, portalAPI+"/profile", "", nil); status != http.StatusConflict {
		t.Fatalf("replayed profile issue = %d, want 409", status)
	}
	const channel = "portal-progress-fixture"
	exec(`UPDATE mdm_scep_challenges SET consumed_at = clock_timestamp() WHERE digest = $1`, challenge)
	associate(channel)
	read(portal, false, false) // Authenticate is not TokenUpdate.
	enrolment := uuid.New()
	exec(`INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally)
		VALUES ($1, $2, $2, 'device', 'fixture-topic', 'fixture-magic', '00', true, 1)`, enrolment, channel)
	exec(`INSERT INTO mdm_issued_access_rights (enrolment_id, rights_mask) VALUES ($1, $2)`, enrolment, enrol.AccessRights)
	read(portal, true, false)
	read(portal, true, false) // Refresh does not consume or change the result.

	callback := portalFixtureSignIn(console)
	if callback.Header().Get("Location") != "/enrol?result=signed-in" {
		t.Fatalf("second sign-in = %d", callback.Code)
	}
	other := consoleAccount{session: fixtureCookie(t, callback, oidc.EnrolmentSessionCookie)}
	read(other, false, false)
	if status := console.call(other, http.MethodPost, portalAPI+"/profile", "", nil); status != http.StatusOK {
		t.Fatalf("second sign-in profile issue = %d, want 200", status)
	}
	// Both challenges are now past their deadline. Only the unspent one is
	// expired: passing the deadline does not undo a completed enrolment.
	exec(`UPDATE mdm_scep_challenges SET expires_at = clock_timestamp() - interval '1 second'
		WHERE digest IN (SELECT profile_challenge_sha256 FROM user_enrolment_sign_ins)`)
	read(other, false, true)
	read(portal, true, false)

	// Even an unfinished second channel makes the profile-to-Mac join ambiguous.
	associate("portal-ambiguous-fixture")
	read(portal, false, false)
}

type portalFixtureProfiles struct{}

func (portalFixtureProfiles) LockUserProfileIssuance(context.Context, pgx.Tx) error { return nil }

func (portalFixtureProfiles) IssueUserProfileTx(ctx context.Context, tx pgx.Tx, now time.Time) (enrolmentlife.UserProfile, error) {
	_, digest, err := enrol.ReserveProfileIssuance(ctx, tx, enrol.AccessRights, now)
	return enrolmentlife.UserProfile{Signed: []byte("fixture profile"), ChallengeSHA256: digest}, err
}

const portalFixturePackage = "fixture package"

type portalFixturePackages struct {
	reads         int
	err           error
	beforeInstall func(context.Context, pgx.Tx) error
}

func (p *portalFixturePackages) InstallPackageInTx(ctx context.Context, tx pgx.Tx) (update.InstallPackage, error) {
	p.reads++
	if p.err != nil {
		return update.InstallPackage{}, p.err
	}
	if p.beforeInstall != nil {
		if err := p.beforeInstall(ctx, tx); err != nil {
			return update.InstallPackage{}, err
		}
	}
	return update.InstallPackage{Version: "1.2.3", Variant: "test", SHA256: sha256.Sum256([]byte(portalFixturePackage)), Size: int64(len(portalFixturePackage))}, nil
}

func (*portalFixturePackages) OpenInstallPackage(context.Context, update.InstallPackage) (update.PackageDownload, error) {
	return update.PackageDownload{Body: io.NopCloser(strings.NewReader(portalFixturePackage)), Size: int64(len(portalFixturePackage))}, nil
}
