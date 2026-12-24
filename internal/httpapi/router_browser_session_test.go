package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type browserRouterReadiness struct{}

func (browserRouterReadiness) Ready(context.Context) error { return nil }

func TestRouterMountsBrowserSessionRuntime(t *testing.T) {
	t.Parallel()

	pool := new(pgxpool.Pool)
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test", Ready: browserRouterReadiness{}, BrowserOrigin: "https://brewmdm.test",
		BrowserSessions: auth.NewStore(pool),
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}

	session := httptest.NewRecorder()
	sessionRequest := httptest.NewRequest(http.MethodGet, "/api/v1/session", nil)
	sessionRequest.Header.Set("Sec-Fetch-Site", "same-origin")
	sessionRequest.Header.Set("Sec-Fetch-Mode", "cors")
	router.ServeHTTP(session, sessionRequest)
	if session.Code != http.StatusOK {
		t.Fatalf("GET session status = %d, want 200", session.Code)
	}

	for _, route := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/session/refresh"},
		{http.MethodPost, "/api/v1/session/logout"},
	} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(route.method, route.path, bytes.NewBufferString(`{}`))
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("%s %s status = %d, want mounted strict 400", route.method, route.path, response.Code)
		}
	}
}

func TestRouterSessionAdvertisesUnconfiguredConsoleSources(t *testing.T) {

	h := startAPITokenHarness(t)
	_, owner := seedReadScopeSession(t.Context(), t, h, authz.Owner)
	_, operator := seedReadScopeSession(t.Context(), t, h, authz.Operator)
	cfg := RouterConfig{
		ReleaseVersion: "test", Ready: browserRouterReadiness{}, BrowserOrigin: browserSessionTestOrigin,
		BrowserSessions: auth.NewStore(h.ApplicationPool()),
	}
	checkSession := func(router http.Handler, creds auth.SessionCredentials, wantApple, wantLinux bool) {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, browserSessionGET("/api/v1/session", creds.SessionToken, creds.CSRFToken))
		var view map[string]any
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &view) != nil || view["authenticated"] != true {
			t.Fatalf("GET session = %d %s", response.Code, response.Body)
		}
		for key, want := range map[string]bool{"appleMDMDisabled": wantApple, "linuxEnrolmentDisabled": wantLinux} {
			got, present := view[key]
			if present != want || (present && got != true) {
				t.Errorf("GET session %s = %v (present %t), want true if %t", key, got, present, want)
			}
		}
	}

	without, err := NewRouter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	checkSession(without, owner, true, true)
	checkSession(without, operator, true, false)
	for _, path := range []string{credentialAlarmsPath, "/api/v1/device-enrollment/preauthorizations"} {
		response := httptest.NewRecorder()
		without.ServeHTTP(response, browserSessionGET(path, owner.SessionToken, owner.CSRFToken))
		if response.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, response.Code)
		}
	}

	cfg.MDMDevices = &MDMDeviceRoutesConfig{
		Sessions: mdmDeviceRouteSessions{}, Service: mdmDeviceFixtureService{},
		ExpectedOrigin: browserSessionTestOrigin, ResponseBytes: 1 << 20,
	}
	cfg.PreauthorizedEnrollment = &PreauthorizedEnrollmentRoutesConfig{
		Sessions: auth.NewStore(h.ApplicationPool()), Service: &preauthorizedEnrollmentServiceStub{},
		ExpectedOrigin: browserSessionTestOrigin,
	}
	with, err := NewRouter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The alarm route is deliberately absent here. An otherwise configured
	// Apple runtime must not make the console ignore that failure.
	checkSession(with, owner, false, false)
}

func TestBrowserSessionOpenAPIIsMountedOnlyWithItsRuntime(t *testing.T) {
	t.Parallel()

	mounted := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)["paths"].(map[string]any)
	want := map[string]string{
		"/api/v1/session":         "get",
		"/api/v1/session/refresh": "post",
		"/api/v1/session/logout":  "post",
	}
	for path, method := range want {
		operations, ok := mounted[path].(map[string]any)
		if !ok || operations[method] == nil {
			t.Errorf("mounted OpenAPI lacks %s %s: %#v", method, path, mounted[path])
		}
	}

	unmounted := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)["paths"].(map[string]any)
	for path := range want {
		if _, ok := unmounted[path]; ok {
			t.Errorf("unmounted OpenAPI exposes %s", path)
		}
	}
}

func TestBrowserSessionOpenAPIFreezesSchemasAndBrowserProofs(t *testing.T) {
	t.Parallel()

	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	paths := document["paths"].(map[string]any)
	components := document["components"].(map[string]any)
	schemas := components["schemas"].(map[string]any)
	for _, name := range []string{
		"BrowserSessionView", "BrowserSessionEnvelope",
	} {
		schema, ok := schemas[name].(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Errorf("schema %s is not a closed object: %#v", name, schemas[name])
		}
	}
	session := schemas["BrowserSessionView"].(map[string]any)
	properties := session["properties"].(map[string]any)
	capabilities := properties["capabilities"].(map[string]any)
	gotCapabilities := capabilities["items"].(map[string]any)["enum"].([]string)
	wantCapabilities := authz.SessionCapabilityNames()
	if !reflect.DeepEqual(gotCapabilities, wantCapabilities) {
		t.Fatalf("BrowserSessionView capabilities = %#v, want %#v", gotCapabilities, wantCapabilities)
	}
	// #1567: endReason is a closed enum of the two ways a session ends on its own.
	endReason, ok := properties["endReason"].(map[string]any)
	if !ok || !reflect.DeepEqual(endReason["enum"], []any{"idle-timeout", "absolute-lifetime"}) {
		t.Fatalf("BrowserSessionView endReason = %#v", properties["endReason"])
	}
	if eligible, ok := properties["deviceDataErasureAuthority"].(map[string]any); !ok || eligible["type"] != "boolean" || eligible["const"] != true {
		t.Fatal("device data erasure authority must be a positive-only boolean")
	}
	if eligible, ok := properties["protectedRelayWriteEligible"].(map[string]any); !ok || eligible["type"] != "boolean" || eligible["const"] != true {
		t.Fatal("protected relay writer eligibility must be a positive-only boolean")
	}
	if scoped, ok := properties["deviceGroupScoped"].(map[string]any); !ok || scoped["type"] != "boolean" || scoped["const"] != true {
		t.Fatal("deviceGroupScoped must be a positive-only boolean")
	}
	for _, required := range session["required"].([]string) {
		if required == "endReason" || required == "protectedRelayWriteEligible" || required == "deviceDataErasureAuthority" || required == "deviceGroupScoped" {
			t.Fatalf("%s must stay optional so an anonymous view without a reason is unchanged", required)
		}
	}

	operations := []struct {
		path, method, success string
		csrf, origin, body    bool
	}{
		{"/api/v1/session", http.MethodGet, "200", false, false, false},
		{"/api/v1/session/refresh", http.MethodPost, "200", true, true, true},
		{"/api/v1/session/logout", http.MethodPost, "200", true, true, true},
	}
	for _, candidate := range operations {
		operation := paths[candidate.path].(map[string]any)[strings.ToLower(candidate.method)].(map[string]any)
		response := operation["responses"].(map[string]any)[candidate.success].(map[string]any)
		if response["content"] == nil || response["headers"] == nil {
			t.Errorf("%s %s lacks exact success content/headers: %#v", candidate.method, candidate.path, response)
		}
		parameters, _ := operation["parameters"].([]map[string]any)
		for name, required := range map[string]bool{
			"Sec-Fetch-Site": true, "Sec-Fetch-Mode": true,
			"X-CSRF-Token": true,
		} {
			found := false
			for _, parameter := range parameters {
				if parameter["name"] == name {
					found = true
					if name == "X-CSRF-Token" && parameter["required"] != candidate.csrf {
						t.Errorf("%s %s CSRF required=%v, want %v", candidate.method, candidate.path, parameter["required"], candidate.csrf)
					}
					break
				}
			}
			if found != required {
				t.Errorf("%s %s parameter %s found=%v, want %v", candidate.method, candidate.path, name, found, required)
			}
		}
		originFound := false
		for _, parameter := range parameters {
			if parameter["name"] == "Origin" {
				originFound = true
				if parameter["required"] != candidate.origin {
					t.Errorf("%s %s Origin required=%v, want %v", candidate.method, candidate.path, parameter["required"], candidate.origin)
				}
			}
		}
		if !originFound {
			t.Errorf("%s %s lacks Origin contract", candidate.method, candidate.path)
		}
		if (operation["requestBody"] != nil) != candidate.body {
			t.Errorf("%s %s request body presence = %v, want %v", candidate.method, candidate.path, operation["requestBody"] != nil, candidate.body)
		}
	}
}
