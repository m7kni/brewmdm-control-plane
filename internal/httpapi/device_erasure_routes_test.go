package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type deviceErasureServiceFunc func(context.Context, device.ErasureRequest) (device.ErasureReceipt, error)

func (fn deviceErasureServiceFunc) Erase(ctx context.Context, request device.ErasureRequest) (device.ErasureReceipt, error) {
	return fn(ctx, request)
}

func TestDeviceErasureRouteDispatchesStrictAuthorizedRequest(t *testing.T) {
	t.Parallel()

	const deviceID = "33333333-3333-4333-8333-333333333333"
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{
		ID:     "11111111-1111-4111-8111-111111111111",
		UserID: "22222222-2222-4222-8222-222222222222",
		Scope:  auth.GeneralSession,
	}
	erasedAt := time.Date(2026, 12, 13, 11, 20, 30, 123456000, time.UTC)
	var serviceCalls int
	router := deviceErasureTestRouter(t, DeviceErasureRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, gotSessionToken, gotCSRFToken []byte, scope authz.SessionScope) (auth.Session, error) {
			if !bytes.Equal(gotSessionToken, sessionToken) || !bytes.Equal(gotCSRFToken, csrfToken) || scope != auth.GeneralSession {
				t.Fatalf("credentials/scope were not the paired general browser session")
			}
			return session, nil
		}),
		Service: deviceErasureServiceFunc(func(_ context.Context, request device.ErasureRequest) (device.ErasureReceipt, error) {
			serviceCalls++
			if request.UserID != session.UserID || request.SessionID != session.ID || request.DeviceID != deviceID || request.ConfirmDeviceName != "Retired Lab Mac " {
				t.Fatalf("request = %#v", request)
			}
			return device.ErasureReceipt{
				DeviceID:       deviceID,
				ErasedByUserID: session.UserID,
				ErasedAt:       erasedAt,
			}, nil
		}),
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	})

	request := ownerEnrollmentRequest(http.MethodPost, "/api/v1/devices/"+deviceID+"/erase", `{"confirmDeviceName":"Retired Lab Mac "}`, sessionToken, csrfToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d cache-control=%q body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	want := `{"deviceId":"33333333-3333-4333-8333-333333333333","erasedByUserId":"22222222-2222-4222-8222-222222222222","erasedAt":"2026-12-13T11:20:30.123456Z"}` + "\n"
	if response.Body.String() != want || serviceCalls != 1 {
		t.Fatalf("body = %q calls=%d, want %q", response.Body.String(), serviceCalls, want)
	}
}

func TestDeviceErasureRouteRejectsSchemaBeforeCredentials(t *testing.T) {
	t.Parallel()

	authCalls, serviceCalls := 0, 0
	router := deviceErasureTestRouter(t, DeviceErasureRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			authCalls++
			return auth.Session{}, nil
		}),
		Service: deviceErasureServiceFunc(func(context.Context, device.ErasureRequest) (device.ErasureReceipt, error) {
			serviceCalls++
			return device.ErasureReceipt{}, nil
		}),
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	})
	const validPath = "/api/v1/devices/33333333-3333-4333-8333-333333333333/erase"
	for _, candidate := range []struct {
		name, path, body string
		adjust           func(*http.Request)
	}{
		{name: "invalid device id", path: "/api/v1/devices/not-a-uuid/erase", body: `{"confirmDeviceName":"Mac"}`},
		{name: "query string", path: validPath + "?force=1", body: `{"confirmDeviceName":"Mac"}`},
		{name: "missing confirmDeviceName", path: validPath, body: `{}`},
		{name: "empty confirmDeviceName", path: validPath, body: `{"confirmDeviceName":""}`},
		{name: "unknown field", path: validPath, body: `{"confirmDeviceName":"Mac","userId":"forged"}`},
		{name: "authorization bearer header", path: validPath, body: `{"confirmDeviceName":"Mac"}`, adjust: func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer synthetic-agent-token")
		}},
		{name: "idempotency key header", path: validPath, body: `{"confirmDeviceName":"Mac"}`, adjust: func(r *http.Request) {
			r.Header.Set("Idempotency-Key", "erasure-key-12345678")
		}},
		{name: "content encoding header", path: validPath, body: `{"confirmDeviceName":"Mac"}`, adjust: func(r *http.Request) {
			r.Header.Set("Content-Encoding", "gzip")
		}},
		{name: "wrong origin", path: validPath, body: `{"confirmDeviceName":"Mac"}`, adjust: func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.example.test")
		}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := ownerEnrollmentRequest(http.MethodPost, candidate.path, candidate.body, []byte("bad"), []byte("bad"))
			if candidate.adjust != nil {
				candidate.adjust(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			assertPublicFailure(t, response, http.StatusBadRequest, "invalid-request")
		})
	}
	if authCalls != 0 || serviceCalls != 0 {
		t.Fatalf("schema failures reached authority: auth=%d service=%d", authCalls, serviceCalls)
	}
}

func TestDeviceErasureRouteRejectsMixedBearerAndBrowserCredentials(t *testing.T) {
	t.Parallel()

	serviceCalls := 0
	router := deviceErasureTestRouter(t, DeviceErasureRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			t.Fatal("a mixed request must not reach browser session authorization")
			return auth.Session{}, nil
		}),
		Service: deviceErasureServiceFunc(func(context.Context, device.ErasureRequest) (device.ErasureReceipt, error) {
			serviceCalls++
			return device.ErasureReceipt{}, nil
		}),
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	})
	request := ownerEnrollmentRequest(
		http.MethodPost,
		"/api/v1/devices/33333333-3333-4333-8333-333333333333/erase",
		`{"confirmDeviceName":"Retired Mac"}`,
		bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)),
		bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)),
	)
	request.Header.Set("Authorization", "Bearer synthetic-agent-token")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	assertPublicFailure(t, response, http.StatusBadRequest, "invalid-request")
	if serviceCalls != 0 {
		t.Fatalf("mixed request reached erasure service %d times", serviceCalls)
	}
}

func TestDeviceErasureRoutePreservesFailureClassesAndStepUp(t *testing.T) {
	t.Parallel()

	const deviceID = "33333333-3333-4333-8333-333333333333"
	sessionToken := bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))

	for _, candidate := range []struct {
		name                    string
		authError, serviceError error
		markStepUp              bool
		wantStatus              int
		wantError               string
		wantCauseSubstr         string
	}{
		{name: "session unavailable", authError: auth.ErrSessionUnavailable, wantStatus: http.StatusUnauthorized, wantError: "unauthorized"},
		{name: "forbidden", serviceError: device.ErrDeviceErasureForbidden, wantStatus: http.StatusForbidden, wantError: "forbidden"},
		{name: "step-up required", serviceError: device.ErrDeviceErasureForbidden, markStepUp: true, wantStatus: http.StatusForbidden, wantError: stepUpRequiredCode, wantCauseSubstr: "identity provider"},
		{name: "not found", serviceError: device.ErrDeviceErasureNotFound, wantStatus: http.StatusNotFound, wantError: "not-found"},
		{name: "conflict", serviceError: device.ErrDeviceErasureConflict, wantStatus: http.StatusConflict, wantError: "invalid-state"},
		{name: "recovery open", serviceError: device.ErrDeviceErasureRecoveryOpen, wantStatus: http.StatusConflict, wantError: "invalid-state", wantCauseSubstr: "Pre-authorised enrolment recovery is still open"},
		{name: "unavailable", serviceError: device.ErrDeviceErasureUnavailable, wantStatus: http.StatusServiceUnavailable, wantError: "unavailable"},
		{name: "invalid empty receipt", wantStatus: http.StatusServiceUnavailable, wantError: "unavailable"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			router, err := NewRouter(RouterConfig{
				ReleaseVersion:       "test",
				Ready:                manifestReady{},
				OIDCSessionAuthority: true,
				DeviceErasure: &DeviceErasureRoutesConfig{
					Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
						return auth.Session{
							ID:     "11111111-1111-4111-8111-111111111111",
							UserID: "22222222-2222-4222-8222-222222222222",
							Scope:  auth.GeneralSession,
						}, candidate.authError
					}),
					Service: deviceErasureServiceFunc(func(ctx context.Context, _ device.ErasureRequest) (device.ErasureReceipt, error) {
						if candidate.markStepUp {
							auth.RecordStepUpRequired(ctx)
						}
						return device.ErasureReceipt{}, candidate.serviceError
					}),
					ExpectedOrigin: ownerEnrollmentTestOrigin,
				},
			})
			if err != nil {
				t.Fatalf("NewRouter: %v", err)
			}
			request := ownerEnrollmentRequest(http.MethodPost, "/api/v1/devices/"+deviceID+"/erase", `{"confirmDeviceName":"Retired Mac"}`, sessionToken, csrfToken)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if candidate.wantCauseSubstr == "" {
				assertPublicFailure(t, response, candidate.wantStatus, candidate.wantError)
				return
			}
			if response.Code != candidate.wantStatus {
				t.Fatalf("response status = %d, want %d; body=%s", response.Code, candidate.wantStatus, response.Body.String())
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
			}
			var payload struct {
				Error     string `json:"error"`
				Cause     string `json:"cause"`
				Retryable *bool  `json:"retryable"`
				RequestID string `json:"requestId"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode failure body: %v", err)
			}
			if payload.Error != candidate.wantError || !strings.Contains(payload.Cause, candidate.wantCauseSubstr) ||
				payload.Retryable == nil || *payload.Retryable || payload.RequestID == "" ||
				response.Header().Get("X-Request-ID") != payload.RequestID {
				t.Fatalf("payload = %#v headers=%v, want error=%q cause~=%q", payload, response.Header(), candidate.wantError, candidate.wantCauseSubstr)
			}
		})
	}
}

func TestRouterMountsAndDocumentsClosedDeviceErasureRoute(t *testing.T) {
	t.Parallel()

	router, err := NewRouter(RouterConfig{
		ReleaseVersion:       "test-release",
		Ready:                manifestReady{},
		OIDCSessionAuthority: true,
		DeviceErasure: &DeviceErasureRoutesConfig{
			Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return auth.Session{}, auth.ErrSessionUnavailable
			}),
			Service: deviceErasureServiceFunc(func(context.Context, device.ErasureRequest) (device.ErasureReceipt, error) {
				return device.ErasureReceipt{}, device.ErrDeviceErasureUnavailable
			}),
			ExpectedOrigin: ownerEnrollmentTestOrigin,
		},
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	if err := chi.Walk(router.(chi.Routes), func(method, route string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == http.MethodPost && route == deviceErasurePath {
			if op, ok := handler.(registeredAgentOperation); !ok || op.agentCapability() != "" {
				t.Fatalf("%s must admit only structural Owner delegation", route)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	head := httptest.NewRecorder()
	router.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/api/v1/devices/33333333-3333-4333-8333-333333333333/erase", nil))
	if head.Code != http.StatusMethodNotAllowed {
		t.Fatalf("erasure HEAD = %d, want 405", head.Code)
	}
	openAPI := httptest.NewRecorder()
	router.ServeHTTP(openAPI, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if openAPI.Code != http.StatusOK {
		t.Fatalf("openapi status = %d", openAPI.Code)
	}
	var document map[string]any
	if err := json.Unmarshal(openAPI.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	paths := document["paths"].(map[string]any)
	item, ok := paths[deviceErasurePath].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI missing path %s", deviceErasurePath)
	}
	operation := item["post"].(map[string]any)
	security := operation["security"].([]any)
	if len(security) != 2 || security[0].(map[string]any)["BrowserSessionCookie"] == nil ||
		security[0].(map[string]any)["BrowserCSRFCookie"] == nil || security[1].(map[string]any)["AgentCredentialBearer"] == nil {
		t.Fatalf("erasure security = %#v, want separate browser and bearer modes", security)
	}
	requestSchema := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if requestSchema["additionalProperties"] != false {
		t.Fatalf("request schema is not closed: %#v", requestSchema)
	}
	properties := requestSchema["properties"].(map[string]any)
	if _, ok := properties["confirmDeviceName"]; !ok || len(properties) != 1 {
		t.Fatalf("request schema properties = %#v, want confirmDeviceName only", properties)
	}
	responseSchema := operation["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if responseSchema["additionalProperties"] != false {
		t.Fatalf("response schema is not closed: %#v", responseSchema)
	}
}

func deviceErasureTestRouter(t *testing.T, config DeviceErasureRoutesConfig) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountDeviceErasureRoutes(router, config); err != nil {
		t.Fatalf("mount device erasure routes: %v", err)
	}
	return router
}
