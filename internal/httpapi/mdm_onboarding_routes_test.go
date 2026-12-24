package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type mdmOnboardingServiceStub struct {
	starts, imports, statuses int
	statusError               error
	startError                error
	recoverError              error
}

func (stub *mdmOnboardingServiceStub) Status(context.Context, auth.Session) (onboarding.Status, error) {
	stub.statuses++
	return onboarding.Status{ReadAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, stub.statusError
}

func (stub *mdmOnboardingServiceStub) Start(_ context.Context, _ auth.Session, _ string) (onboarding.StartResult, error) {
	stub.starts++
	if stub.startError != nil {
		return onboarding.StartResult{}, stub.startError
	}
	return onboarding.StartResult{ID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), SignedRequest: []byte("request")}, nil
}
func (stub *mdmOnboardingServiceStub) Recover(_ context.Context, _ auth.Session) (onboarding.StartResult, error) {
	stub.starts++
	if stub.recoverError != nil {
		return onboarding.StartResult{}, stub.recoverError
	}
	return onboarding.StartResult{ID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), SignedRequest: []byte("request")}, nil
}
func (stub *mdmOnboardingServiceStub) Import(_ context.Context, _ auth.Session, _ string, _ []byte, _ string) error {
	stub.imports++
	return nil
}
func TestMDMPushOnboardingRoutesRequireBrowserCSRFBeforeDispatch(t *testing.T) {
	t.Parallel()
	service := &mdmOnboardingServiceStub{}
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
	})
	if err := MountMDMPushOnboardingRoutes(router, MDMPushOnboardingRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/onboarding/start", bytes.NewBufferString("{}"))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "0123456789abcdef")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || service.starts != 0 {
		t.Fatalf("no CSRF = %d starts=%d", response.Code, service.starts)
	}
	addOnboardingBrowserCredentials(request)
	request.Body = io.NopCloser(bytes.NewBufferString("{}"))
	request.ContentLength = 2
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || service.starts != 1 {
		t.Fatalf("valid start=%d starts=%d body=%s", response.Code, service.starts, response.Body.String())
	}
}
func TestMDMPushOnboardingCertificateRouteDecodesBoundedDER(t *testing.T) {
	t.Parallel()
	service := &mdmOnboardingServiceStub{}
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
	})
	if err := MountMDMPushOnboardingRoutes(router, MDMPushOnboardingRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	body := `{"certificate":"` + base64.StdEncoding.EncodeToString([]byte("certificate")) + `","accountHint":"owner@example.test"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/onboarding/11111111-1111-4111-8111-111111111111/certificate", bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || service.imports != 1 {
		t.Fatalf("import=%d calls=%d", response.Code, service.imports)
	}
}

func TestMDMPushOnboardingRoutesExplainSignerFailure(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		name          string
		path          string
		err           error
		code          string
		retryable     bool
		causeContains []string
		causeMissing  []string
	}{
		{
			name:          "start transport",
			path:          "/api/v1/mdm/onboarding/start",
			err:           onboarding.ErrSigningUnavailable,
			code:          "mdm-push-signing-unavailable",
			retryable:     true,
			causeContains: []string{"could not be reached", "saved", "Recover"},
			causeMissing:  []string{"verified customer", "committed"},
		},
		{
			name:          "recover invalid artifact",
			path:          "/api/v1/mdm/onboarding/recover",
			err:           onboarding.ErrInvalidSignedRequest,
			code:          "mdm-push-signing-response-invalid",
			causeContains: []string{"invalid response", "saved", "Recover"},
			causeMissing:  []string{"verified customer", "mdm-push-signing-unavailable"},
		},
	} {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			service := &mdmOnboardingServiceStub{}
			if testCase.path == "/api/v1/mdm/onboarding/start" {
				service.startError = testCase.err
			} else {
				service.recoverError = testCase.err
			}
			router := chi.NewRouter()
			sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
			})
			if err := MountMDMPushOnboardingRoutes(router, MDMPushOnboardingRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, testCase.path, bytes.NewBufferString("{}"))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			if testCase.path == "/api/v1/mdm/onboarding/start" {
				request.Header.Set("Idempotency-Key", "0123456789abcdef")
			}
			addOnboardingBrowserCredentials(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusServiceUnavailable || service.starts != 1 {
				t.Fatalf("signer failure=%d starts=%d body=%s", response.Code, service.starts, response.Body.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if payload["error"] != testCase.code {
				t.Fatalf("error code=%v", payload["error"])
			}
			cause, ok := payload["cause"].(string)
			if !ok {
				t.Fatalf("cause=%q", cause)
			}
			for _, phrase := range testCase.causeContains {
				if !strings.Contains(cause, phrase) {
					t.Fatalf("cause=%q missing %q", cause, phrase)
				}
			}
			for _, phrase := range testCase.causeMissing {
				if strings.Contains(cause, phrase) {
					t.Fatalf("cause=%q unexpectedly contains %q", cause, phrase)
				}
			}
			if payload["retryable"] != testCase.retryable {
				t.Fatalf("retryable=%v", payload["retryable"])
			}
		})
	}
}

func TestMDMPushOnboardingRoutesKeepOperatorErrorDistinctFromSignerFailure(t *testing.T) {
	t.Parallel()
	service := &mdmOnboardingServiceStub{startError: onboarding.ErrConflict}
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
	})
	if err := MountMDMPushOnboardingRoutes(router, MDMPushOnboardingRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/onboarding/start", bytes.NewBufferString("{}"))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "0123456789abcdef")
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("operator error=%d body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["error"] != "invalid-state" || strings.Contains(strings.ToLower(response.Body.String()), "verified customer") {
		t.Fatalf("operator error payload=%v", payload)
	}
}
func addOnboardingBrowserCredentials(request *http.Request) {
	session := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	request.AddCookie(&http.Cookie{Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(session)})
	request.AddCookie(&http.Cookie{Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrf)})
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrf))
}

type mdmOnboardingImportRefusalStub struct {
	mdmOnboardingServiceStub
	importError error
}

func (stub *mdmOnboardingImportRefusalStub) Import(context.Context, auth.Session, string, []byte, string) error {
	stub.imports++
	return stub.importError
}

func TestMDMPushOnboardingImportRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"topic change", errors.Join(errors.New("wrapped"), onboarding.ErrTopicChanged), "mdm-push-topic-changed"},
		{"wrong certificate or conflict", onboarding.ErrConflict, "invalid-state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &mdmOnboardingImportRefusalStub{importError: tc.err}
			sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
			})
			router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: dependencyReadinessFunc(func(context.Context) error { return nil }), MDMOnboarding: &MDMPushOnboardingRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/onboarding/11111111-1111-4111-8111-111111111111/certificate", strings.NewReader(`{"certificate":"Y2VydA==","accountHint":"owner@example.test"}`))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			addOnboardingBrowserCredentials(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var payload map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if response.Code != 409 || payload["error"] != tc.code || payload["retryable"] != false || response.Header().Get("Cache-Control") != "no-store" || service.imports != 1 {
				t.Fatalf("import refusal: status=%d payload=%v imports=%d", response.Code, payload, service.imports)
			}
			capture := append([]byte(nil), response.Body.Bytes()...)
			response = httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
			var document map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
				t.Fatal(err)
			}
			if err := validateLayerResponse(t, document, "/api/v1/mdm/onboarding/{id}/certificate", "post", "409", capture); err != nil {
				t.Fatalf("captured refusal violates published schema: %v", err)
			}
			path, ok := document["paths"].(map[string]any)["/api/v1/mdm/onboarding/{id}/certificate"].(map[string]any)
			if !ok {
				t.Fatal("import OpenAPI path missing")
			}
			schema := path["post"].(map[string]any)["responses"].(map[string]any)["409"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			found := false
			for _, alternative := range schema["oneOf"].([]any) {
				body := alternative.(map[string]any)
				if body["properties"].(map[string]any)["error"].(map[string]any)["const"] == tc.code {
					found = body["additionalProperties"] == false
				}
			}
			if !found {
				t.Fatalf("missing closed %s schema: %v", tc.code, schema)
			}
		})
	}
}
