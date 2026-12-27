package oidc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

func TestHTTPStartUsesActiveConnectionAndSetsStrictCorrelationCookie(t *testing.T) {
	t.Parallel()

	authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{
		begin: AuthorizationRequest{
			URL:                "https://issuer.example.test/authorize?client_id=client",
			BrowserCorrelation: "browser-correlation",
		},
	}}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start", nil)
	setNavigationRequest(request, "same-origin")
	response := httptest.NewRecorder()

	routes.ServeHTTP(response, request)

	if response.Code != http.StatusSeeOther || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Location") != authentication.authentication.begin.URL {
		t.Fatalf("response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %#v", cookies)
	}
	cookie := cookies[0]
	if cookie.Name != "__Host-brewmdm-oidc-correlation" || cookie.Value != authentication.authentication.begin.BrowserCorrelation ||
		cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode ||
		cookie.MaxAge != int(wave4auth.OIDCV1AuthorizationAttemptLifetimeSeconds) {
		t.Fatalf("correlation cookie = %#v", cookie)
	}
	if authentication.calls != 1 || authentication.authentication.beginCalls != 1 {
		t.Fatalf("factory calls = %d, begin calls = %d", authentication.calls, authentication.authentication.beginCalls)
	}
}

func TestHTTPStartAdmissionExhaustionReturnsTooManyRequests(t *testing.T) {
	t.Parallel()

	authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{beginErr: ErrAdmissionExhausted}}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start", nil)
	setNavigationRequest(request, "same-origin")
	response := httptest.NewRecorder()

	routes.ServeHTTP(response, request)

	if response.Code != http.StatusTooManyRequests || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != "{\"error\":\"authentication-unavailable\"}\n" {
		t.Fatalf("response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	if response.Header().Get("Location") != "" || len(response.Result().Cookies()) != 0 {
		t.Fatalf("exhausted response exposed redirect or cookies: headers=%v cookies=%#v", response.Header(), response.Result().Cookies())
	}
}

func TestHTTPConfigGetReturnsOnlyRedactedConnection(t *testing.T) {
	t.Parallel()

	configuration := &httpConfigurationStub{get: Connection{ // #nosec G101 -- these are opaque test custody locators, not credential material.
		Issuer: "https://issuer.example.test", ClientID: "client",
		ClientSecretReference: "secret://oidc/primary", ClientSecretVersionLocator: "version/1",
		RedirectURI: "https://brewmdm.test/api/v1/auth/oidc/callback", JITEnabled: true, ConfigRevision: 1,
	}}
	routes := testHTTPRoutes(t, configuration, &httpAuthenticationFactoryStub{})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil)
	setOwnerBrowserGETRequest(request)
	response := httptest.NewRecorder()

	routes.ServeHTTP(response, request)

	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	if strings.Contains(response.Body.String(), "secret://") || strings.Contains(response.Body.String(), "version/1") || response.Body.String() != `{"connection":{"clientId":"client","issuer":"https://issuer.example.test","jitEnabled":true,"redirectUri":"https://brewmdm.test/api/v1/auth/oidc/callback","revision":1,"secretReferenceConfigured":true}}`+"\n" {
		t.Fatalf("response body = %q", response.Body.String())
	}
}

func TestHTTPConfigGetAllowsBrowserOriginForms(t *testing.T) {
	t.Parallel()

	for name, origin := range map[string]string{
		"browser omits Origin": "",
		"exact Origin":         "https://brewmdm.test",
	} {
		name, origin := name, origin
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			routes := testHTTPRoutes(t, &httpConfigurationStub{}, &httpAuthenticationFactoryStub{})
			request := httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil)
			setOwnerBrowserGETRequest(request)
			if origin != "" {
				request.Header.Set("Origin", origin)
			}
			response := httptest.NewRecorder()

			routes.ServeHTTP(response, request)

			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != "{\"connection\":null}\n" {
				t.Fatalf("response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
			}
		})
	}
}

func TestHTTPAdmissionMutationRequiresExactOrigin(t *testing.T) {
	t.Parallel()

	routes := testHTTPRoutes(t, &httpConfigurationStub{}, &httpAuthenticationFactoryStub{})
	request := httptest.NewRequest(http.MethodPut, "/api/v1/oidc/admission", strings.NewReader(validAdmissionUpdate))
	setOwnerBrowserRequest(request)
	request.Header.Del("Origin")
	response := httptest.NewRecorder()

	routes.ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != "{\"error\":\"invalid-request\"}\n" {
		t.Fatalf("response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
}

var fixtureSessionExpiry = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

func TestHTTPCallbackSetsGeneralSessionCookiesAndClearsCorrelation(t *testing.T) {
	t.Parallel()

	authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{complete: GeneralSession{
		ID:                uuid.MustParse("33333333-3333-4333-8333-333333333333"),
		UserID:            uuid.MustParse("44444444-4444-4444-8444-444444444444"),
		AbsoluteExpiresAt: fixtureSessionExpiry,
		SessionToken:      bytes.Repeat([]byte{0x31}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)),
		CSRFToken:         bytes.Repeat([]byte{0x32}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)),
	}}}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value&code=code-value", nil)
	setNavigationRequest(request, "cross-site")
	request.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "browser-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
	response := httptest.NewRecorder()

	routes.ServeHTTP(response, request)

	if response.Code != http.StatusSeeOther || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Location") != "/" {
		t.Fatalf("response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	if authentication.authentication.completeCalls != 1 || authentication.authentication.state != "state-value" || authentication.authentication.code != "code-value" || authentication.authentication.correlation != "browser-correlation" {
		t.Fatalf("completion = calls:%d state:%q code:%q correlation:%q", authentication.authentication.completeCalls, authentication.authentication.state, authentication.authentication.code, authentication.authentication.correlation)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 3 {
		t.Fatalf("cookies = %#v", cookies)
	}
	assertClearedCorrelationCookie(t, cookies[0])
	assertGeneralSessionCookie(t, cookies[1], "__Host-brewmdm-session", true, authentication.authentication.complete.SessionToken)
	assertGeneralSessionCookie(t, cookies[2], "__Host-brewmdm-csrf", false, authentication.authentication.complete.CSRFToken)
}

func TestHTTPCallbackAcceptsProviderAddedSessionState(t *testing.T) {
	t.Parallel()

	// A real Microsoft Entra authorization response carries session_state alongside
	// code and state. Requiring exactly two query parameters rejected every live
	// sign-in with invalid-request while every test here passed, because the tests
	// only ever sent the two parameters the handler reads.
	for _, rawQuery := range []string{
		"state=state-value&code=code-value&session_state=007bc79a-d932-355e-c8ea-86f42eda1b6a",
		"code=code-value&session_state=007bc79a-d932-355e-c8ea-86f42eda1b6a&state=state-value",
		"state=state-value&code=code-value&client_info=eyJ1aWQiOiJ4In0",
	} {
		t.Run(rawQuery, func(t *testing.T) {
			t.Parallel()

			authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{complete: GeneralSession{
				ID:                uuid.MustParse("77777777-7777-4777-8777-777777777777"),
				UserID:            uuid.MustParse("88888888-8888-4888-8888-888888888888"),
				AbsoluteExpiresAt: fixtureSessionExpiry,
				SessionToken:      bytes.Repeat([]byte{0x51}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)),
				CSRFToken:         bytes.Repeat([]byte{0x52}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)),
			}}}
			routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
			request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?"+rawQuery, nil)
			setNavigationRequest(request, "cross-site")
			request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "browser-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
			response := httptest.NewRecorder()

			routes.ServeHTTP(response, request)

			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
				t.Fatalf("response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
			}
			// The ignored parameters must not reach the authorization exchange.
			if authentication.authentication.completeCalls != 1 || authentication.authentication.state != "state-value" || authentication.authentication.code != "code-value" {
				t.Fatalf("completion = calls:%d state:%q code:%q", authentication.authentication.completeCalls, authentication.authentication.state, authentication.authentication.code)
			}
		})
	}
}

func TestHTTPCallbackAlwaysSuppressesReferrer(t *testing.T) {
	t.Parallel()

	validSession := GeneralSession{
		ID:                uuid.MustParse("55555555-5555-4555-8555-555555555555"),
		UserID:            uuid.MustParse("66666666-6666-4666-8666-666666666666"),
		AbsoluteExpiresAt: fixtureSessionExpiry,
		SessionToken:      bytes.Repeat([]byte{0x41}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)),
		CSRFToken:         bytes.Repeat([]byte{0x42}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)),
	}
	missingExpiry := validSession
	missingExpiry.AbsoluteExpiresAt = time.Time{}
	tests := map[string]struct {
		authentication httpAuthenticationStub
		wantStatus     int
	}{
		"success":              {authentication: httpAuthenticationStub{complete: validSession}, wantStatus: http.StatusSeeOther},
		"failure":              {authentication: httpAuthenticationStub{completeErr: ErrUnavailable}, wantStatus: http.StatusUnauthorized},
		"missing absolute end": {authentication: httpAuthenticationStub{complete: missingExpiry}, wantStatus: http.StatusUnauthorized},
	}
	for name, test := range tests {
		name, test := name, test
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			routes := testHTTPRoutes(t, &httpConfigurationStub{}, &httpAuthenticationFactoryStub{authentication: test.authentication})
			request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value&code=code-value", nil)
			setNavigationRequest(request, "cross-site")
			request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "browser-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
			response := httptest.NewRecorder()

			routes.ServeHTTP(response, request)

			if response.Code != test.wantStatus || response.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("response = %d Referrer-Policy=%q headers=%v", response.Code, response.Header().Get("Referrer-Policy"), response.Header())
			}
		})
	}
}

func TestHTTPCallbackRefusalOnlyRedirectsCorrelatedHTMLNavigation(t *testing.T) {
	t.Parallel()

	const invalid = "{\"error\":\"invalid-request\"}\n"
	const unavailable = "{\"error\":\"authentication-unavailable\"}\n"
	const codeQuery = "state=private-state&code=private-code&session_state=%2Fdevices"
	const providerErrorQuery = "error=access_denied&error_description=private-provider-diagnostic&state=private-state"
	for _, tc := range []struct {
		name, site, mode, accept, query string
		correlated                      bool
		wantStatus                      int
		wantBody                        string
	}{
		{"document", "cross-site", "navigate", "text/html,application/xhtml+xml,*/*;q=0.8", codeQuery, true, http.StatusSeeOther, ""},
		{"provider error", "cross-site", "navigate", "text/html", providerErrorQuery, true, http.StatusSeeOther, ""},
		{"JSON client", "cross-site", "navigate", "application/json", codeQuery, true, http.StatusUnauthorized, unavailable},
		{"JSON provider error", "cross-site", "navigate", "application/json", providerErrorQuery, true, http.StatusBadRequest, invalid},
		{"wildcard client", "cross-site", "navigate", "*/*", codeQuery, true, http.StatusUnauthorized, unavailable},
		{"not correlated", "cross-site", "navigate", "text/html", codeQuery, false, http.StatusUnauthorized, unavailable},
		{"address bar", "none", "navigate", "text/html", codeQuery, true, http.StatusBadRequest, invalid},
		{"fetch", "same-origin", "cors", "text/html", codeQuery, true, http.StatusBadRequest, invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			factory := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{completeErr: errors.New("private-provider-diagnostic")}}
			routes := testHTTPRoutes(t, &httpConfigurationStub{}, factory)
			request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?"+tc.query, nil)
			setNavigationRequest(request, tc.site)
			request.Header.Set("Sec-Fetch-Mode", tc.mode)
			request.Header.Set("Accept", tc.accept)
			if tc.correlated {
				request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "browser-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
			}
			response := httptest.NewRecorder()
			routes.ServeHTTP(response, request)

			location := ""
			if tc.wantStatus == http.StatusSeeOther {
				location = "/sign-in/error#"
			}
			if response.Code != tc.wantStatus || response.Body.String() != tc.wantBody || response.Header().Get("Location") != location ||
				response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("callback did not return the expected closed response: status %d, want %d", response.Code, tc.wantStatus)
			}
			cookies := response.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("refusal set %d cookies, want only correlation deletion", len(cookies))
			}
			assertClearedCorrelationCookie(t, cookies[0])
		})
	}
}

func TestHTTPCallbackRejectsHostileIngressAndAlwaysClearsCorrelation(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*http.Request){
		"extra query":     func(request *http.Request) { request.URL.RawQuery += "&extra=value" },
		"duplicate state": func(request *http.Request) { request.URL.RawQuery += "&state=second" },
		"origin":          func(request *http.Request) { request.Header.Set("Origin", "https://issuer.example.test") },
		"oversized request target": func(request *http.Request) {
			request.URL.RawQuery = "state=" + strings.Repeat("s", DefaultLimits().AuthorizationCallbackIngressBytes) + "&code=code"
			request.RequestURI = request.URL.RequestURI()
		},
	}
	for name, mutate := range tests {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			authentication := &httpAuthenticationFactoryStub{}
			routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
			request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state&code=code", nil)
			setNavigationRequest(request, "cross-site")
			request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
			mutate(request)
			response := httptest.NewRecorder()

			routes.ServeHTTP(response, request)

			if response.Code != http.StatusBadRequest || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != "{\"error\":\"invalid-request\"}\n" {
				t.Fatalf("response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
			}
			if authentication.calls != 0 {
				t.Fatalf("authentication factory calls = %d", authentication.calls)
			}
			cookies := response.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("cookies = %#v", cookies)
			}
			assertClearedCorrelationCookie(t, cookies[0])
		})
	}
}

func TestPostgresHTTPConfigurationReadNeedsTheAccessCapability(t *testing.T) {
	harness := startOIDCSchema(t)
	ctx := context.Background()
	service := NewPostgresHTTPConfiguration(harness.ApplicationPool())
	bound := bindTestConnection(ctx, t, harness, ClientBinding{Issuer: "https://issuer.example.test", ClientID: "bound-client", RedirectURI: "https://brewmdm.test/api/v1/auth/oidc/callback"})

	for _, candidate := range []struct {
		name, role      string
		signedIn, fresh bool
		allowed         bool
	}{
		{name: "Owner", role: "owner", signedIn: true, fresh: true, allowed: true},
		{name: "Admin", role: "admin", signedIn: true, fresh: true, allowed: true},
		{name: "Admin with an old proof", role: "admin", signedIn: true, allowed: true},
		{name: "Operator", role: "operator", signedIn: true, fresh: true},
		{name: "Auditor", role: "auditor", signedIn: true, fresh: true, allowed: true},
		{name: "Owner session no provider proved", role: "owner", fresh: true},
	} {
		session := seedHTTPAuthoritySession(ctx, t, harness, candidate.role, candidate.signedIn, candidate.fresh)
		got, err := service.Get(ctx, session)
		if candidate.allowed && (err != nil || got.ClientID != bound.ClientID || got.ConfigRevision != 1) {
			t.Fatalf("Get() %s = %#v, %v, want the bound connection under AccessRead authority", candidate.name, got, err)
		}
		if !candidate.allowed && (!errors.Is(err, ErrHTTPForbidden) || got.ConfigRevision != 0) {
			t.Fatalf("Get() %s = revision %d, %v, want no configuration and forbidden", candidate.name, got.ConfigRevision, err)
		}
	}
}

func testHTTPRoutes(t *testing.T, configuration HTTPConfiguration, authentication HTTPAuthenticationFactory) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	err := MountHTTPRoutes(router, HTTPRoutesConfig{
		Sessions: ownerHTTPSessionsStub{}, Configuration: configuration, Authentication: authentication,
		Admission: httpAdmissionStub{}, ExpectedOrigin: "https://brewmdm.test",
	})
	if err != nil {
		t.Fatalf("MountHTTPRoutes() error = %v", err)
	}
	return router
}

type ownerHTTPSessionsStub struct{}

func (ownerHTTPSessionsStub) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
}

type httpConfigurationStub struct {
	get    Connection
	getErr error
}

func (stub *httpConfigurationStub) Get(context.Context, auth.Session) (Connection, error) {
	if stub.getErr != nil {
		return Connection{}, stub.getErr
	}
	if stub.get.Issuer == "" {
		return Connection{}, ErrNotConfigured
	}
	return stub.get, nil
}

const validAdmissionUpdate = `{"jitEnabled":true,"expectedRevision":1,"providerAssignmentRestricted":true}`

// httpAdmissionStub refuses every write it is reached with, so a request that
// must stop earlier cannot pass for one that did.
type httpAdmissionStub struct{}

func (httpAdmissionStub) Get(context.Context, auth.Session) (AdmissionPolicy, error) {
	return AdmissionPolicy{Revision: 1}, nil
}

func (httpAdmissionStub) Set(context.Context, auth.Session, AdmissionUpdate) (AdmissionPolicy, error) {
	return AdmissionPolicy{}, ErrHTTPConflict
}

type httpAuthenticationFactoryStub struct {
	authentication httpAuthenticationStub
	err            error
	calls          int
}

func (stub *httpAuthenticationFactoryStub) SignInConfigured(context.Context) (bool, error) {
	return stub.err == nil, stub.err
}

func (stub *httpAuthenticationFactoryStub) Active(context.Context) (HTTPAuthentication, error) {
	stub.calls++
	return &stub.authentication, stub.err
}

type httpAuthenticationStub struct {
	begin         AuthorizationRequest
	beginErr      error
	beginCalls    int
	complete      GeneralSession
	completeErr   error
	completeCalls int
	state         string
	code          string
	correlation   string
	// Identity-provider step-up.
	stepUpBegin         AuthorizationRequest
	stepUpBeginErr      error
	stepUpCompleteErr   error
	stepUpCompleteCalls int
	stepUpUser          uuid.UUID
	stepUpSession       uuid.UUID
	stepUpCancelRef     uuid.UUID
	stepUpCancelResult  StepUpCancellation
	stepUpCancelErr     error
}

func (stub *httpAuthenticationStub) BeginStepUp(_ context.Context, userID, sessionID uuid.UUID) (AuthorizationRequest, error) {
	stub.stepUpUser, stub.stepUpSession = userID, sessionID
	return stub.stepUpBegin, stub.stepUpBeginErr
}

func (stub *httpAuthenticationStub) CompleteStepUp(_ context.Context, sessionID uuid.UUID, state, code, correlation string) error {
	stub.stepUpCompleteCalls++
	stub.stepUpSession, stub.state, stub.code, stub.correlation = sessionID, state, code, correlation
	return stub.stepUpCompleteErr
}

func (stub *httpAuthenticationStub) CancelStepUp(_ context.Context, userID, sessionID, attemptRef uuid.UUID) (StepUpCancellation, error) {
	stub.stepUpUser, stub.stepUpSession, stub.stepUpCancelRef = userID, sessionID, attemptRef
	return stub.stepUpCancelResult, stub.stepUpCancelErr
}

func (stub *httpAuthenticationStub) BeginAuthorization(context.Context) (AuthorizationRequest, error) {
	stub.beginCalls++
	return stub.begin, stub.beginErr
}

func (stub *httpAuthenticationStub) CompleteAuthorization(_ context.Context, state, code, correlation string) (GeneralSession, error) {
	stub.completeCalls++
	stub.state = state
	stub.code = code
	stub.correlation = correlation
	return stub.complete, stub.completeErr
}

func setOwnerBrowserRequest(request *http.Request) {
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x21}, sha256.Size))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, sha256.Size))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://brewmdm.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session}) // #nosec G124 -- request Cookie headers contain only name and value.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf})       // #nosec G124 -- request Cookie headers contain only name and value.
}

func setOwnerBrowserGETRequest(request *http.Request) {
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x21}, sha256.Size))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, sha256.Size))
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session}) // #nosec G124 -- request Cookie headers contain only name and value.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf})       // #nosec G124 -- request Cookie headers contain only name and value.
}

func setNavigationRequest(request *http.Request, site string) {
	request.Header.Set("Sec-Fetch-Site", site)
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
}

func assertClearedCorrelationCookie(t *testing.T, cookie *http.Cookie) {
	t.Helper()
	if cookie.Name != "__Host-brewmdm-oidc-correlation" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge >= 0 {
		t.Fatalf("cleared correlation cookie = %#v", cookie)
	}
}

func assertGeneralSessionCookie(t *testing.T, cookie *http.Cookie, name string, httpOnly bool, value []byte) {
	t.Helper()
	if cookie.Name != name || cookie.Value != base64.RawURLEncoding.EncodeToString(value) || cookie.Path != "/" || !cookie.Secure || cookie.HttpOnly != httpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 0 || !cookie.Expires.Equal(fixtureSessionExpiry) {
		t.Fatalf("%s cookie = %#v", name, cookie)
	}
}

// bindTestConnection stores the connection for binding and marks it as the one
// the deployment bound at startup, so sessions proved through it carry authority.
func bindTestConnection(ctx context.Context, t *testing.T, harness *testdb.Harness, binding ClientBinding) Connection {
	t.Helper()
	connection := testConnectionConfig(t, binding, binding.Issuer+"/authorize", binding.Issuer+"/token", binding.Issuer+"/keys", false)
	created, err := NewConnectionConfigStore(harness.ApplicationPool()).Create(ctx, connection)
	if err != nil {
		t.Fatalf("store the bound connection: %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE oidc_connections SET trust_digest = config_digest`); err != nil {
		t.Fatalf("bind the connection: %v", err)
	}
	return created
}

// seedHTTPAuthoritySession inserts a user of role with a general session. The
// provider proved it when signedIn, and its proof is recent when fresh.
func seedHTTPAuthoritySession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string, signedIn, fresh bool) auth.Session {
	t.Helper()
	userID := uuid.New()
	sessionID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES ($1) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("insert authority user: %v", err)
	}
	freshAt := time.Unix(1, 0).UTC()
	tokenDigest := sha256.Sum256([]byte(sessionID.String() + " token"))
	csrfDigest := sha256.Sum256([]byte(sessionID.String() + " csrf"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (
id, user_id, scope, token_digest, csrf_digest, fresh_at,
created_at, last_seen_at, idle_expires_at, absolute_expires_at
) VALUES ($1, $2, 'general', $3, $4, $5, clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
		sessionID, userID, tokenDigest[:], csrfDigest[:], freshAt); err != nil {
		t.Fatalf("insert authority session: %v", err)
	}
	if fresh {
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 second' WHERE id = $1`, sessionID); err != nil {
			t.Fatalf("make authority session fresh: %v", err)
		}
	}
	if signedIn {
		testdb.SignIn(ctx, t, harness.AdminPool(), sessionID)
	}
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: auth.GeneralSession}
}

type failingOwnerSessions struct{ err error }

func (sessions failingOwnerSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{}, sessions.err
}

func TestHTTPOwnerRouteKeepsASessionWhenTheCheckCannotBeMade(t *testing.T) {
	t.Parallel()
	for want, sessionErr := range map[int]error{
		http.StatusUnauthorized:       auth.ErrSessionUnavailable,
		http.StatusServiceUnavailable: errors.New("session backend"),
	} {
		router := chi.NewRouter()
		if err := MountHTTPRoutes(router, HTTPRoutesConfig{
			Sessions: failingOwnerSessions{sessionErr}, Configuration: &httpConfigurationStub{}, Authentication: &httpAuthenticationFactoryStub{},
			Admission: httpAdmissionStub{}, ExpectedOrigin: "https://brewmdm.test",
		}); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil)
		setOwnerBrowserGETRequest(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != want {
			t.Errorf("session error %v answered %d, want %d", sessionErr, response.Code, want)
		}
	}
}
