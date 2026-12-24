package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestUnavailableHTTPRoutesRefuseEveryOIDCSurfaceWithClosedResponses(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		request func() *http.Request
		status  int
		body    string
	}{
		"owner read": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil)
				setOwnerBrowserGETRequest(request)
				return request
			},
			status: http.StatusServiceUnavailable, body: "{\"error\":\"unavailable\"}\n",
		},
		"authorization start": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start", nil)
				setNavigationRequest(request, "same-origin")
				return request
			},
			status: http.StatusServiceUnavailable, body: "{\"error\":\"authentication-unavailable\"}\n",
		},
		"authorization callback": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value&code=code-value", nil)
				setNavigationRequest(request, "cross-site")
				request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "browser-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
				return request
			},
			status: http.StatusUnauthorized, body: "{\"error\":\"authentication-unavailable\"}\n",
		},
	}

	for name, testCase := range tests {
		name, testCase := name, testCase
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			routes := unavailableHTTPRoutes(t)
			ctx, causes := captureAuthenticationCauses(t)
			response := httptest.NewRecorder()

			routes.ServeHTTP(response, testCase.request().WithContext(ctx))

			if response.Code != testCase.status || response.Body.String() != testCase.body {
				t.Fatalf("response = %d %q, want %d %q", response.Code, response.Body.String(), testCase.status, testCase.body)
			}
			if response.Header().Get("Content-Type") != "application/json" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response headers = %v", response.Header())
			}
			if name == "authorization callback" {
				if response.Header().Get("Referrer-Policy") != "no-referrer" {
					t.Fatalf("callback Referrer-Policy = %q", response.Header().Get("Referrer-Policy"))
				}
				cookies := response.Result().Cookies()
				if len(cookies) != 1 {
					t.Fatalf("callback cookies = %#v", cookies)
				}
				assertClearedCorrelationCookie(t, cookies[0])
			} else if len(response.Result().Cookies()) != 0 {
				t.Fatalf("unexpected response cookies = %#v", response.Result().Cookies())
			}
			if got := onlyCause(t, causes()); got != "process-custody-configuration-absent" {
				t.Fatalf("cause = %q, want process-custody-configuration-absent", got)
			}
		})
	}
}

func TestUnavailableHTTPRoutesRetainHeaderAndOwnerSessionValidation(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		request func() *http.Request
		status  int
		body    string
		cause   string
	}{
		"owner header rejection": {
			request: func() *http.Request { return httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil) },
			status:  http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n", cause: "owner-request-headers-rejected",
		},
		"owner session rejection": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil)
				setOwnerBrowserGETRequest(request)
				request.Header.Del("X-CSRF-Token")
				return request
			},
			status: http.StatusUnauthorized, body: "{\"error\":\"authentication-unavailable\"}\n", cause: "owner-credentials-absent",
		},
	}
	for name, testCase := range tests {
		name, testCase := name, testCase
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			routes := unavailableHTTPRoutes(t)
			ctx, causes := captureAuthenticationCauses(t)
			response := httptest.NewRecorder()
			routes.ServeHTTP(response, testCase.request().WithContext(ctx))
			if response.Code != testCase.status || response.Body.String() != testCase.body {
				t.Fatalf("response = %d %q, want %d %q", response.Code, response.Body.String(), testCase.status, testCase.body)
			}
			if got := onlyCause(t, causes()); got != testCase.cause {
				t.Fatalf("cause = %q, want %q", got, testCase.cause)
			}
		})
	}
}

func TestUnavailableHTTPRoutesAreSafeForConcurrentRequests(t *testing.T) {
	t.Parallel()

	routes := unavailableHTTPRoutes(t)
	var wait sync.WaitGroup
	errors := make(chan string, 64)
	for index := 0; index < 64; index++ {
		index := index
		wait.Add(1)
		go func() {
			defer wait.Done()
			var request *http.Request
			var wantStatus int
			switch index % 4 {
			case 0:
				request = httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil)
				setOwnerBrowserGETRequest(request)
				wantStatus = http.StatusServiceUnavailable
			case 1:
				request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start", nil)
				setNavigationRequest(request, "same-origin")
				wantStatus = http.StatusServiceUnavailable
			case 2:
				request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value&code=code-value", nil)
				setNavigationRequest(request, "cross-site")
				request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "browser-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
				wantStatus = http.StatusUnauthorized
			default:
				request = httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil)
				wantStatus = http.StatusBadRequest
			}
			response := httptest.NewRecorder()
			routes.ServeHTTP(response, request.WithContext(context.Background()))
			if response.Code != wantStatus {
				errors <- response.Body.String()
			}
		}()
	}
	wait.Wait()
	close(errors)
	for response := range errors {
		t.Errorf("concurrent unavailable response = %q", response)
	}
}

func unavailableHTTPRoutes(t *testing.T) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	config := NewUnavailableHTTPRoutesConfig(ownerHTTPSessionsStub{}, "https://brewmdm.test")
	if config == nil || config.Sessions == nil || config.Configuration == nil || config.Authentication == nil {
		t.Fatal("NewUnavailableHTTPRoutesConfig() did not return a complete route config")
	}
	if err := MountHTTPRoutes(router, *config); err != nil {
		t.Fatalf("MountHTTPRoutes() error = %v", err)
	}
	return router
}
