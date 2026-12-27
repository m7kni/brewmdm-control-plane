package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

const browserSessionTestOrigin = "https://brewmdm.test"

func fixtureSessionAssignments(role authz.Role) []auth.Assignment {
	a := auth.Assignment{ID: uuid.MustParse("33333333-3333-4333-8333-333333333333"), Role: role, Capabilities: authz.CapabilitySetOf(authz.Capabilities(role)...)}
	if role == authz.Custom {
		a.CustomRoleID = uuid.NullUUID{UUID: uuid.New(), Valid: true}
		a.Capabilities = authz.Grantable()
	}
	return []auth.Assignment{a}
}

type browserSessionStoreStub struct {
	get       func(context.Context, []byte, []byte) (auth.BrowserSessionView, error)
	refresh   func(context.Context, []byte, []byte) (auth.Session, auth.BrowserSessionView, error)
	logout    func(context.Context, []byte, []byte) error
	elevation func(context.Context, []byte, []byte, bool) (auth.SessionElevation, error)
}

func (stub browserSessionStoreStub) SessionElevation(ctx context.Context, sessionToken, csrfToken []byte) (auth.SessionElevation, error) {
	if stub.elevation == nil {
		return auth.SessionElevation{}, auth.ErrSessionUnavailable
	}
	return stub.elevation(ctx, sessionToken, csrfToken, false)
}

func (stub browserSessionStoreStub) EndSessionElevation(ctx context.Context, sessionToken, csrfToken []byte) (auth.SessionElevation, error) {
	if stub.elevation == nil {
		return auth.SessionElevation{}, auth.ErrSessionUnavailable
	}
	return stub.elevation(ctx, sessionToken, csrfToken, true)
}

func (stub browserSessionStoreStub) GetBrowserSession(ctx context.Context, sessionToken, csrfToken []byte) (auth.BrowserSessionView, error) {
	return stub.get(ctx, sessionToken, csrfToken)
}

func (stub browserSessionStoreStub) RefreshBrowserSession(ctx context.Context, sessionToken, csrfToken []byte) (auth.Session, auth.BrowserSessionView, error) {
	return stub.refresh(ctx, sessionToken, csrfToken)
}

func (stub browserSessionStoreStub) LogoutBrowserSession(ctx context.Context, sessionToken, csrfToken []byte) error {
	return stub.logout(ctx, sessionToken, csrfToken)
}

func TestBrowserSessionRouteReturnsExactAnonymousView(t *testing.T) {
	t.Parallel()

	store := browserSessionStoreStub{get: func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) {
		return auth.BrowserSessionView{}, nil
	}}
	router := chi.NewRouter()
	if err := mountBrowserSessionRoutesForTest(router, browserSessionRoutesTestConfig{
		Store: store, ExpectedOrigin: browserSessionTestOrigin,
	}); err != nil {
		t.Fatalf("mountBrowserSessionRoutesForTest() error = %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	want := `{"authenticated":false,"userId":null,"displayName":null,"role":null,"capabilities":[],"scope":null,"ownerAuthority":false,"idleExpiresAt":null,"absoluteExpiresAt":null}` + "\n"
	if response.Code != http.StatusOK || response.Body.String() != want || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d cache=%q body=%q, want 200 no-store %q", response.Code, response.Header().Get("Cache-Control"), response.Body.String(), want)
	}
}

// #1567 AC2: an anonymous view whose presented session ended on its own says
// why; an unknown reason or a reason on an authenticated view is a dependency
// failure, never a guessed message.
func TestBrowserSessionRouteNamesWhyAPresentedSessionEnded(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		view   auth.BrowserSessionView
		status int
		want   string
	}{
		{auth.BrowserSessionView{EndReason: auth.SessionEndedIdleTimeout}, http.StatusOK, `{"authenticated":false,"userId":null,"displayName":null,"role":null,"capabilities":[],"scope":null,"ownerAuthority":false,"idleExpiresAt":null,"absoluteExpiresAt":null,"endReason":"idle-timeout"}` + "\n"},
		{auth.BrowserSessionView{EndReason: auth.SessionEndedAbsoluteLifetime}, http.StatusOK, `{"authenticated":false,"userId":null,"displayName":null,"role":null,"capabilities":[],"scope":null,"ownerAuthority":false,"idleExpiresAt":null,"absoluteExpiresAt":null,"endReason":"absolute-lifetime"}` + "\n"},
		{auth.BrowserSessionView{EndReason: "revoked"}, http.StatusServiceUnavailable, ""},
		{auth.BrowserSessionView{
			Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Owner, Scope: auth.GeneralSession,
			IdleExpiresAt: time.Date(2026, 8, 5, 20, 0, 0, 0, time.UTC), AbsoluteExpiresAt: time.Date(2026, 8, 5, 21, 0, 0, 0, time.UTC),
			EndReason: auth.SessionEndedIdleTimeout,
		}, http.StatusServiceUnavailable, ""},
	} {
		view := tc.view
		store := browserSessionStoreStub{get: func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) {
			return view, nil
		}}
		router := chi.NewRouter()
		if err := mountBrowserSessionRoutesForTest(router, browserSessionRoutesTestConfig{
			Store: store, ExpectedOrigin: browserSessionTestOrigin,
		}); err != nil {
			t.Fatalf("mountBrowserSessionRoutesForTest() error = %v", err)
		}
		request := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != tc.status || (tc.want != "" && response.Body.String() != tc.want) {
			t.Fatalf("view %#v: response = %d %q, want %d %q", tc.view, response.Code, response.Body.String(), tc.status, tc.want)
		}
	}
}

func TestBrowserSessionRouteReturnsCapabilitiesForEveryRole(t *testing.T) {
	t.Parallel()

	roles := []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor}
	for _, role := range roles {
		role := role
		t.Run(string(role), func(t *testing.T) {
			t.Parallel()
			idle := time.Date(2026, 8, 7, 20, 0, 0, 0, time.UTC)
			store := browserSessionStoreStub{get: func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) {
				return auth.BrowserSessionView{
					Authenticated:     true,
					UserID:            "22222222-2222-4222-8222-222222222222",
					Role:              role,
					Assignments:       fixtureSessionAssignments(role),
					Scope:             auth.GeneralSession,
					IdleExpiresAt:     idle,
					AbsoluteExpiresAt: idle.Add(time.Hour),
				}, nil
			}}
			router := browserSessionTestRouter(t, store)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, browserSessionGET("/api/v1/session", nil, nil))

			var payload struct {
				Role         authz.Role         `json:"role"`
				Capabilities []authz.Capability `json:"capabilities"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if response.Code != http.StatusOK || payload.Role != role || !reflect.DeepEqual(payload.Capabilities, authz.Capabilities(role)) {
				t.Fatalf("response = %d role=%q capabilities=%#v", response.Code, payload.Role, payload.Capabilities)
			}
			canEditTerms := false
			for _, capability := range payload.Capabilities {
				if capability == "policy.terms.manage" || capability == authz.ManageAuthenticators {
					t.Fatalf("ordinary browser session projects retired/recovery authority %q", capability)
				}
				canEditTerms = canEditTerms || capability == authz.PolicyActivate
			}
			if canEditTerms != (role == authz.Owner || role == authz.Admin) {
				t.Fatalf("%s policy terms edit visibility drifted", role)
			}
		})
	}
}

func TestBrowserSessionAdminAssignmentProjectsFleetAccessWithoutOwnership(t *testing.T) {
	t.Parallel()
	grants := fixtureSessionAssignments(authz.Operator)
	grants[0].Limited = true
	grants = append(grants, fixtureSessionAssignments(authz.Admin)...)
	grants[1].ID = uuid.New()
	idle := time.Now().UTC().Add(time.Hour)
	view := auth.BrowserSessionView{Authenticated: true, UserID: uuid.NewString(), Role: authz.Operator, Assignments: grants, Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: idle.Add(time.Hour)}
	for _, oidcOnly := range []bool{false, true} {
		router := chi.NewRouter()
		store := browserSessionStoreStub{get: func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) { return view, nil }}
		if err := mountBrowserSessionRoutesForTest(router, browserSessionRoutesTestConfig{Store: store, ExpectedOrigin: browserSessionTestOrigin, OIDCOnly: oidcOnly, DeviceGroupScopes: &deviceGroupScopeFake{restricted: true}}); err != nil {
			t.Fatal(err)
		}
		token, csrf := browserSessionTestCredentials()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, browserSessionGET("/api/v1/session", token, csrf))
		var got browserSessionResponse
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &got) != nil || got.OwnerAuthority || got.DeviceGroupScoped || len(got.Assignments) != 2 || !got.Assignments[0].Limited || got.Assignments[1].Limited {
			t.Fatalf("oidc=%t mixed Admin session: %d %s", oidcOnly, response.Code, response.Body)
		}
		for _, capability := range []authz.Capability{"policy.activate", "device.approve", "device.revoke", "endpoint-secrets.manage", "mdm.ade.manage", "vetted-commands.manage", "notifications.manage", "brewfiles.manage", "identity.manage", "remediation.manage", "audit.export", "sbom.export", "sbom.verifier-metadata.export"} {
			if !slices.Contains(got.Capabilities, capability) || !slices.Contains(got.Assignments[1].Capabilities, capability) || slices.Contains(got.Assignments[0].Capabilities, capability) {
				t.Errorf("oidc=%t: %s not confined to the Admin assignment", oidcOnly, capability)
			}
		}
		if slices.Contains(got.Capabilities, authz.ApproveDeviceEnrollment) {
			t.Fatal("server enrolment approval leaked into the browser capability list")
		}
	}
}

func TestBrowserSessionKeepsNavigationSeparateFromAssignmentRights(t *testing.T) {
	t.Parallel()
	idle := time.Date(2026, 8, 7, 20, 0, 0, 0, time.UTC)
	grants := fixtureSessionAssignments(authz.Auditor)
	customID := uuid.New()
	grants = append(grants, auth.Assignment{
		ID: uuid.New(), Role: authz.Custom, CustomRoleID: uuid.NullUUID{UUID: customID, Valid: true}, Limited: true,
		Capabilities: authz.CapabilitySetOf(authz.FleetRead, authz.OperationsRead, authz.OperationsCreate),
	})
	// A display label cannot supply structural authority or capabilities.
	store := browserSessionStoreStub{get: func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) {
		return auth.BrowserSessionView{Authenticated: true, UserID: uuid.NewString(), Role: authz.Owner, Assignments: grants, Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: idle.Add(time.Hour)}, nil
	}}
	router := chi.NewRouter()
	if err := mountBrowserSessionRoutesForTest(router, browserSessionRoutesTestConfig{Store: store, ExpectedOrigin: browserSessionTestOrigin, OIDCOnly: true, DeviceErasureMounted: true, DeviceGroupScopes: &deviceGroupScopeFake{restricted: false}}); err != nil {
		t.Fatal(err)
	}
	token, csrf := browserSessionTestCredentials()
	response := httptest.NewRecorder()
	router.ServeHTTP(response, browserSessionGET("/api/v1/session", token, csrf))
	var got browserSessionResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &got) != nil || got.OwnerAuthority || got.DeviceDataErasureAuthority || !got.DeviceGroupScoped || len(got.Assignments) != 2 || !slices.Contains(got.Capabilities, authz.OperationsCreate) || slices.Contains(got.Capabilities, authz.PolicyActivate) {
		t.Fatalf("session projection: %d %s", response.Code, response.Body)
	}
	read, write := got.Assignments[0], got.Assignments[1]
	if read.Limited || read.Role != authz.Auditor || slices.Contains(read.Capabilities, authz.OperationsCreate) || !write.Limited || write.CustomRoleID != customID.String() || write.Role != "" || !slices.Contains(write.Capabilities, authz.OperationsCreate) {
		t.Fatalf("assignment scopes: %+v", got.Assignments)
	}
}

func TestBrowserSessionRouteChecksSuppliedCSRF(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := browserSessionTestCredentials()
	idle := time.Date(2026, 8, 7, 20, 0, 0, 0, time.UTC)
	calls := 0
	store := browserSessionStoreStub{get: func(_ context.Context, session, csrf []byte) (auth.BrowserSessionView, error) {
		calls++
		if !bytes.Equal(session, sessionToken) || !bytes.Equal(csrf, csrfToken) {
			t.Fatal("session read must use the fixture's existing credential pair")
		}
		return auth.BrowserSessionView{
			Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Auditor, Assignments: fixtureSessionAssignments(authz.Auditor),
			Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: idle.Add(time.Hour),
		}, nil
	}}
	router := browserSessionTestRouter(t, store)

	read := func(header func(http.Header)) *httptest.ResponseRecorder {
		request := browserSessionGET("/api/v1/session", sessionToken, csrfToken)
		header(request.Header)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	legacy := read(func(header http.Header) { header.Del("X-CSRF-Token") })
	bound := read(func(http.Header) {})
	if legacy.Code != http.StatusOK || bound.Code != http.StatusOK ||
		!strings.Contains(bound.Body.String(), `"authenticated":true`) || strings.Contains(bound.Body.String(), `"protectedRelayWriteEligible"`) ||
		legacy.Body.String() != bound.Body.String() || legacy.Header().Get("Cache-Control") != "no-store" || bound.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("absent and verified header must return the same signed-in no-store view without a writer: %d and %d", legacy.Code, bound.Code)
	}
	callsBeforeRefusal := calls
	invalid := read(func(header http.Header) { header.Set("X-CSRF-Token", "") })
	if invalid.Code != http.StatusUnauthorized || !strings.Contains(invalid.Body.String(), `"error":"unauthorized"`) || invalid.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("supplied invalid header = %d, want existing no-store authentication refusal", invalid.Code)
	}
	if calls != callsBeforeRefusal || invalid.Header().Get("Set-Cookie") != "" {
		t.Fatal("refusing the supplied proof must not read the store or change cookies")
	}
}

func TestBrowserSessionRouteRejectsMissingFetchMetadata(t *testing.T) {
	t.Parallel()

	calls := 0
	store := browserSessionStoreStub{get: func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) {
		calls++
		return auth.BrowserSessionView{}, nil
	}}
	router := chi.NewRouter()
	if err := mountBrowserSessionRoutesForTest(router, browserSessionRoutesTestConfig{
		Store: store, ExpectedOrigin: browserSessionTestOrigin,
	}); err != nil {
		t.Fatalf("mountBrowserSessionRoutesForTest() error = %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest || calls != 0 {
		t.Fatalf("response = %d calls=%d body=%q, want 400 and no store call", response.Code, calls, response.Body.String())
	}
}

func TestMountBrowserSessionRoutesRejectsNilConcreteStore(t *testing.T) {
	t.Parallel()

	if err := MountBrowserSessionRoutes(chi.NewRouter(), nil, browserSessionTestOrigin); err == nil {
		t.Fatal("MountBrowserSessionRoutes() accepted a nil concrete store")
	}
}

func TestBrowserSessionRefreshReturnsExactViewAndReissuesPairedCookies(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := browserSessionTestCredentials()
	idle := time.Date(2026, 8, 5, 20, 0, 0, 123000000, time.UTC)
	absolute := idle.Add(time.Hour)
	store := inertBrowserSessionStore()
	store.refresh = func(_ context.Context, gotSession, gotCSRF []byte) (auth.Session, auth.BrowserSessionView, error) {
		if !bytes.Equal(gotSession, sessionToken) || !bytes.Equal(gotCSRF, csrfToken) {
			t.Fatal("refresh did not receive paired credentials")
		}
		return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession, IdleExpiresAt: idle, IdleRemaining: time.Minute, ExpiresAt: absolute}, auth.BrowserSessionView{
			Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Owner, Assignments: fixtureSessionAssignments(authz.Owner), Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: absolute,
		}, nil
	}
	router := browserSessionTestRouter(t, store)
	request := browserSessionMutation(http.MethodPost, "/api/v1/session/refresh", `{}`, sessionToken, csrfToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	const caps = `["fleet-config:export","fleet-config:plan","fleet-config:apply","fleet.read","vulnerabilities.read","fleet.metadata.read","fleet.metadata.manage","fleet.metadata.redact","device-groups.read","device-groups.manage","fleet.ring.read","fleet.ring.manage","endpoint.update.read","endpoint.update.manage","device.approve","device.revoke","operations.read","operations.create","operations.cancel","software.manage","policy.read","policy.activate","access.read","access.mutate","governance.read","governance.mutate","catalogue.requests.read","catalogue.requests.manage","reports.read","reports.manage","brew-configuration.read","brew-configuration.manage","commands.read","commands.run","custom-attributes.read","custom-attributes.manage","endpoint-secrets.manage","conformance.read","diagnostics.manage","vetted-commands.manage","notifications.manage","brewfiles.manage","audit.export","sbom.export","sbom.verifier-metadata.export","identity.manage","remediation.manage","mdm.ade.manage","mdm.lost-mode.manage","mdm.location.read","mdm.remote-operations","mdm.enrolment-links.manage","device.destructive","device-secrets.reveal","audit.read","vetted-commands.run","device.commands.cancel","scripts.manage","scripts.run"]`
	want := `{"session":{"assignments":[{"id":"33333333-3333-4333-8333-333333333333","role":"owner","limited":false,"capabilities":` + caps + `}],"authenticated":true,"userId":"22222222-2222-4222-8222-222222222222","displayName":null,"role":"owner","capabilities":` + caps + `,"scope":"general","ownerAuthority":true,"idleExpiresAt":"2026-08-05T20:00:00.123Z","absoluteExpiresAt":"2026-08-05T21:00:00.123Z"}}` + "\n"
	if response.Code != http.StatusOK || response.Body.String() != want {
		t.Fatalf("refresh = %d %q, want %q", response.Code, response.Body.String(), want)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 2 || cookies[0].Path != "/" || cookies[1].Path != "/" || !cookies[0].Secure || !cookies[0].HttpOnly || !cookies[1].Secure || cookies[1].HttpOnly {
		t.Fatalf("refreshed cookies = %#v", cookies)
	}
}

func TestBrowserSessionLogoutClearsHostCookies(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := browserSessionTestCredentials()
	store := inertBrowserSessionStore()
	store.logout = func(context.Context, []byte, []byte) error { return nil }
	router := browserSessionTestRouter(t, store)
	request := browserSessionMutation(http.MethodPost, "/api/v1/session/logout", `{}`, sessionToken, csrfToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK || response.Body.String() != `{"status":"logged-out"}`+"\n" {
		t.Fatalf("logout = %d %q", response.Code, response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 2 || cookies[0].MaxAge >= 0 || cookies[1].MaxAge >= 0 || cookies[0].Path != "/" || cookies[1].Path != "/" || !cookies[0].HttpOnly || cookies[1].HttpOnly {
		t.Fatalf("cleared cookies = %#v", cookies)
	}
}

func TestBrowserSessionMutationsRejectHostileHeadersAndBodiesBeforeAuthority(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := browserSessionTestCredentials()
	for _, candidate := range []struct {
		name string
		body string
		edit func(*http.Request)
	}{
		{name: "unknown body field", body: `{"organizationId":"forged"}`},
		{name: "duplicate body field", body: `{"x":1,"x":1}`},
		{name: "cross origin", body: `{}`, edit: func(request *http.Request) { request.Header.Set("Origin", "https://attacker.invalid") }},
		{name: "cross site", body: `{}`, edit: func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{name: "content encoding", body: `{}`, edit: func(request *http.Request) { request.Header.Set("Content-Encoding", "gzip") }},
		{name: "csrf mismatch", body: `{}`, edit: func(request *http.Request) {
			request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, len(csrfToken))))
		}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			calls := 0
			store := inertBrowserSessionStore()
			store.logout = func(context.Context, []byte, []byte) error { calls++; return nil }
			router := browserSessionTestRouter(t, store)
			request := browserSessionMutation(http.MethodPost, "/api/v1/session/logout", candidate.body, sessionToken, csrfToken)
			if candidate.edit != nil {
				candidate.edit(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest && candidate.name != "csrf mismatch" {
				t.Fatalf("response = %d %q", response.Code, response.Body.String())
			}
			if candidate.name == "csrf mismatch" && response.Code != http.StatusUnauthorized {
				t.Fatalf("csrf mismatch = %d %q", response.Code, response.Body.String())
			}
			if calls != 0 {
				t.Fatal("invalid request reached logout store")
			}
		})
	}
}

func TestBrowserSessionElevationRejectsHostileGETsBeforeStore(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := browserSessionTestCredentials()
	for _, candidate := range []struct {
		name       string
		edit       func(*http.Request)
		wantStatus int
	}{
		{name: "missing fetch metadata", edit: func(request *http.Request) { request.Header.Del("Sec-Fetch-Site") }, wantStatus: http.StatusBadRequest},
		{name: "cross origin", edit: func(request *http.Request) { request.Header.Set("Origin", "https://attacker.invalid") }, wantStatus: http.StatusBadRequest},
		{name: "request content type", edit: func(request *http.Request) { request.Header.Set("Content-Type", "application/json") }, wantStatus: http.StatusBadRequest},
		{name: "csrf mismatch", edit: func(request *http.Request) {
			request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, len(csrfToken))))
		}, wantStatus: http.StatusUnauthorized},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			calls := 0
			store := inertBrowserSessionStore()
			store.elevation = func(context.Context, []byte, []byte, bool) (auth.SessionElevation, error) {
				calls++
				return auth.SessionElevation{}, nil
			}
			router := browserSessionTestRouter(t, store)
			request := browserSessionGET("/api/v1/session/step-up", sessionToken, csrfToken)
			candidate.edit(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != candidate.wantStatus || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response = %d cache=%q body=%q", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
			}
			if calls != 0 {
				t.Fatal("invalid GET reached the session store")
			}
		})
	}
}

func inertBrowserSessionStore() browserSessionStoreStub {
	return browserSessionStoreStub{
		get: func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) {
			return auth.BrowserSessionView{}, nil
		},
		refresh: func(context.Context, []byte, []byte) (auth.Session, auth.BrowserSessionView, error) {
			return auth.Session{}, auth.BrowserSessionView{}, errors.New("unexpected refresh")
		},
		logout: func(context.Context, []byte, []byte) error { return errors.New("unexpected logout") },
	}
}

func browserSessionTestRouter(t *testing.T, store browserSessionStoreStub) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := mountBrowserSessionRoutesForTest(router, browserSessionRoutesTestConfig{Store: store, ExpectedOrigin: browserSessionTestOrigin}); err != nil {
		t.Fatalf("mount browser session routes: %v", err)
	}
	return router
}

func browserSessionTestCredentials() ([]byte, []byte) {
	// #nosec G115 -- generated browser-auth limits are validated below MaxInt before route construction.
	return bytes.Repeat([]byte{0x11}, int(generatedBrowserAuthLimits().GeneralSessionTokenBytes)), bytes.Repeat([]byte{0x22}, int(generatedBrowserAuthLimits().GeneralSessionCSRFTokenBytes))
}

func browserSessionMutation(method, path, body string, sessionToken, csrfToken []byte) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", browserSessionTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	addBrowserSessionCredentials(request, sessionToken, csrfToken)
	return request
}

func browserSessionGET(path string, sessionToken, csrfToken []byte) *http.Request {
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if sessionToken != nil || csrfToken != nil {
		addBrowserSessionCredentials(request, sessionToken, csrfToken)
	}
	return request
}

func addBrowserSessionCredentials(request *http.Request, sessionToken, csrfToken []byte) {
	// #nosec G124 -- request-cookie fixtures carry no response-only security attributes.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken)})
	// #nosec G124 -- request-cookie fixtures carry no response-only security attributes.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken)})
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
}

func TestOIDCBrowserSessionEmitsDeviceDataErasureAuthorityOnlyForBuiltInOwnerAndAdmin(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := browserSessionTestCredentials()
	idle := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	absolute := idle.Add(time.Hour)
	for _, tc := range []struct {
		name           string
		oidcOnly       bool
		erasureMounted bool
		view           auth.BrowserSessionView
		wantOwner      bool
		wantErasure    bool
	}{
		{
			name: "OIDC Owner with erasure mounted", oidcOnly: true, erasureMounted: true,
			view:      auth.BrowserSessionView{Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Owner, Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: absolute},
			wantOwner: true, wantErasure: true,
		},
		{
			name: "OIDC Admin with erasure mounted", oidcOnly: true, erasureMounted: true,
			view:      auth.BrowserSessionView{Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Admin, Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: absolute},
			wantOwner: false, wantErasure: true,
		},
		{
			name: "OIDC custom role with all grantable capabilities is excluded", oidcOnly: true, erasureMounted: true,
			view:      auth.BrowserSessionView{Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Custom, Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: absolute},
			wantOwner: false, wantErasure: false,
		},
		{
			name: "OIDC Operator is excluded", oidcOnly: true, erasureMounted: true,
			view:      auth.BrowserSessionView{Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Operator, Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: absolute},
			wantOwner: false, wantErasure: false,
		},
		{
			name: "OIDC anonymous omits erasure authority", oidcOnly: true, erasureMounted: true,
			view:      auth.BrowserSessionView{},
			wantOwner: false, wantErasure: false,
		},
		{
			name: "OIDC Admin without erasure route mounted omits erasure authority", oidcOnly: true, erasureMounted: false,
			view:      auth.BrowserSessionView{Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Admin, Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: absolute},
			wantOwner: false, wantErasure: false,
		},
		{
			name: "non-OIDC Admin with erasure mounted omits erasure authority", oidcOnly: false, erasureMounted: true,
			view:      auth.BrowserSessionView{Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Admin, Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: absolute},
			wantOwner: false, wantErasure: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := inertBrowserSessionStore()
			if tc.view.Authenticated {
				tc.view.Assignments = fixtureSessionAssignments(tc.view.Role)
			}
			store.get = func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) { return tc.view, nil }
			store.refresh = func(context.Context, []byte, []byte) (auth.Session, auth.BrowserSessionView, error) {
				return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: tc.view.UserID, Scope: auth.GeneralSession, IdleExpiresAt: idle, IdleRemaining: time.Minute, ExpiresAt: absolute}, tc.view, nil
			}
			cfg := browserSessionRoutesTestConfig{
				Store: store, ExpectedOrigin: browserSessionTestOrigin,
				OIDCOnly: tc.oidcOnly, DeviceErasureMounted: tc.erasureMounted,
			}
			router := chi.NewRouter()
			if err := mountBrowserSessionRoutesForTest(router, cfg); err != nil {
				t.Fatalf("mountBrowserSessionRoutesForTest: %v", err)
			}
			checkView := func(label string, body map[string]any) {
				t.Helper()
				if body["ownerAuthority"] != tc.wantOwner {
					t.Fatalf("%s ownerAuthority = %#v, want %t", label, body["ownerAuthority"], tc.wantOwner)
				}
				got, present := body["deviceDataErasureAuthority"]
				if present != tc.wantErasure || (present && got != true) {
					t.Fatalf("%s deviceDataErasureAuthority = (%#v, %t), want present=%t", label, got, present, tc.wantErasure)
				}
			}
			getResp := httptest.NewRecorder()
			router.ServeHTTP(getResp, browserSessionGET("/api/v1/session", sessionToken, csrfToken))
			if getResp.Code != http.StatusOK {
				t.Fatalf("GET /api/v1/session = %d %s", getResp.Code, getResp.Body.String())
			}
			var sessionBody map[string]any
			if err := json.Unmarshal(getResp.Body.Bytes(), &sessionBody); err != nil {
				t.Fatalf("decode GET /api/v1/session: %v", err)
			}
			checkView("GET /api/v1/session", sessionBody)

			if !tc.view.Authenticated {
				return
			}
			refreshResp := httptest.NewRecorder()
			router.ServeHTTP(refreshResp, browserSessionMutation(http.MethodPost, "/api/v1/session/refresh", `{}`, sessionToken, csrfToken))
			if refreshResp.Code != http.StatusOK {
				t.Fatalf("POST /api/v1/session/refresh = %d %s", refreshResp.Code, refreshResp.Body.String())
			}
			var envelope struct {
				Session map[string]any `json:"session"`
			}
			if err := json.Unmarshal(refreshResp.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("decode POST /api/v1/session/refresh: %v", err)
			}
			checkView("POST /api/v1/session/refresh", envelope.Session)
		})
	}
}

// Session and refresh advertise deviceGroupScoped:true only when the caller is
// restricted by a device-group scope and never for an Owner, failing closed if
// the scope resolver errors (#2927).
func TestBrowserSessionRouteAdvertisesDeviceGroupScope(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := browserSessionTestCredentials()
	idle := time.Date(2026, 8, 7, 20, 0, 0, 0, time.UTC)
	absolute := idle.Add(time.Hour)
	makeStore := func(role authz.Role) browserSessionStoreStub {
		view := auth.BrowserSessionView{
			Authenticated: true, SessionID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222",
			Role: role, Assignments: fixtureSessionAssignments(role), Scope: auth.GeneralSession, IdleExpiresAt: idle, AbsoluteExpiresAt: absolute,
		}
		return browserSessionStoreStub{
			get: func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) { return view, nil },
			refresh: func(context.Context, []byte, []byte) (auth.Session, auth.BrowserSessionView, error) {
				return auth.Session{
					ID: view.SessionID, UserID: view.UserID, Scope: auth.GeneralSession,
					IdleExpiresAt: idle, IdleRemaining: time.Minute, ExpiresAt: absolute,
				}, view, nil
			},
		}
	}
	mount := func(store browserSessionStore, resolver DeviceGroupScopeResolver, oidcOnly bool) chi.Router {
		t.Helper()
		router := chi.NewRouter()
		if err := mountBrowserSessionRoutesForTest(router, browserSessionRoutesTestConfig{
			Store: store, ExpectedOrigin: browserSessionTestOrigin,
			DeviceGroupScopes: resolver, OIDCOnly: oidcOnly,
		}); err != nil {
			t.Fatal(err)
		}
		return router
	}

	for _, oidcOnly := range []bool{false, true} {
		router := mount(makeStore(authz.Operator), &deviceGroupScopeFake{restricted: true}, oidcOnly)
		got := httptest.NewRecorder()
		router.ServeHTTP(got, browserSessionGET("/api/v1/session", sessionToken, csrfToken))
		if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"deviceGroupScoped":true`) {
			t.Fatalf("oidcOnly=%t session = %d %s, want deviceGroupScoped:true", oidcOnly, got.Code, got.Body.String())
		}
		refreshed := httptest.NewRecorder()
		router.ServeHTTP(refreshed, browserSessionMutation(http.MethodPost, "/api/v1/session/refresh", `{}`, sessionToken, csrfToken))
		if refreshed.Code != http.StatusOK || !strings.Contains(refreshed.Body.String(), `"deviceGroupScoped":true`) {
			t.Fatalf("oidcOnly=%t refresh = %d %s, want deviceGroupScoped:true", oidcOnly, refreshed.Code, refreshed.Body.String())
		}
	}

	unscoped := mount(makeStore(authz.Operator), &deviceGroupScopeFake{restricted: false}, true)
	got := httptest.NewRecorder()
	unscoped.ServeHTTP(got, browserSessionGET("/api/v1/session", sessionToken, csrfToken))
	if got.Code != http.StatusOK || strings.Contains(got.Body.String(), `"deviceGroupScoped"`) {
		t.Fatalf("unscoped session = %d %s, must omit deviceGroupScoped", got.Code, got.Body.String())
	}

	owner := mount(makeStore(authz.Owner), &deviceGroupScopeFake{restricted: true}, true)
	gotOwner := httptest.NewRecorder()
	owner.ServeHTTP(gotOwner, browserSessionGET("/api/v1/session", sessionToken, csrfToken))
	if gotOwner.Code != http.StatusOK || strings.Contains(gotOwner.Body.String(), `"deviceGroupScoped"`) {
		t.Fatalf("owner session = %d %s, must never advertise deviceGroupScoped", gotOwner.Code, gotOwner.Body.String())
	}

	failing := mount(makeStore(authz.Operator), &deviceGroupScopeFake{err: errors.New("scope unavailable")}, true)
	gotFail := httptest.NewRecorder()
	failing.ServeHTTP(gotFail, browserSessionGET("/api/v1/session", sessionToken, csrfToken))
	if gotFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("failing scope session = %d, want 503", gotFail.Code)
	}
	gotRefreshFail := httptest.NewRecorder()
	failing.ServeHTTP(gotRefreshFail, browserSessionMutation(http.MethodPost, "/api/v1/session/refresh", `{}`, sessionToken, csrfToken))
	if gotRefreshFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("failing scope refresh = %d, want 503", gotRefreshFail.Code)
	}
}
