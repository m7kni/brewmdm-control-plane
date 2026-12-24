package mdmreadsuite

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

func TestMDMPushOnboardingStatusStrictBrowserGET(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*http.Request)
		code   int
	}{
		{"browser GET without Origin", func(*http.Request) {}, 200},
		{"exact Origin", func(r *http.Request) { r.Header.Set("Origin", ownerEnrollmentTestOrigin) }, 200},
		{"raw query", func(r *http.Request) { r.URL.RawQuery = "anything=1" }, 400},
		{"bare question mark", func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		{"body", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("x")) }, 400},
		{"nonzero length", func(r *http.Request) { r.ContentLength = 1 }, 400},
		{"unknown length", func(r *http.Request) { r.ContentLength = -1 }, 400},
		{"transfer encoding", func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, 400},
		{"Content-Type", func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, 400},
		{"empty Content-Type", func(r *http.Request) { r.Header["Content-Type"] = []string{""} }, 400},
		{"Content-Encoding", func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") }, 400},
		{"Idempotency-Key", func(r *http.Request) { r.Header.Set("Idempotency-Key", "0123456789abcdef") }, 400},
		{"wrong Origin", func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, 400},
		{"duplicate Origin", func(r *http.Request) {
			r.Header["Origin"] = []string{ownerEnrollmentTestOrigin, ownerEnrollmentTestOrigin}
		}, 400},
		{"cross-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 400},
		{"missing fetch site", func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") }, 400},
		{"duplicate fetch mode", func(r *http.Request) { r.Header.Add("Sec-Fetch-Mode", "cors") }, 400},
		{"wrong fetch mode", func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "navigate") }, 400},
		{"no cookies", func(r *http.Request) { r.Header.Del("Cookie") }, 401},
		{"missing CSRF", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 401},
		{"mismatched CSRF", func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43)) }, 401},
		{"duplicate CSRF", func(r *http.Request) { r.Header.Add("X-CSRF-Token", r.Header.Get("X-CSRF-Token")) }, 401},
		{"duplicate cookie", func(r *http.Request) { r.AddCookie(r.Cookies()[0]) }, 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &mdmOnboardingServiceStub{}
			sessionCalls := 0
			sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				sessionCalls++
				return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
			})
			router := chi.NewRouter()
			if err := httpapi.MountMDMPushOnboardingRoutes(router, httpapi.MDMPushOnboardingRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
				t.Fatal(err)
			}
			request := pushStatusRequest(t.Context())
			tc.mutate(request)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)
			if recorder.Code != tc.code || recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("code=%d want %d headers=%v body=%s", recorder.Code, tc.code, recorder.Header(), recorder.Body.String())
			}
			expected := 0
			if tc.code == 200 {
				expected = 1
			}
			if service.statuses != expected || sessionCalls != expected {
				t.Fatalf("dispatch service=%d sessions=%d want %d", service.statuses, sessionCalls, expected)
			}
		})
	}
}

func TestMDMPushOnboardingStatusFailureClasses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		code int
	}{
		{"owner refusal", httpapi.ErrOwnerEnrollmentForbidden, 403},
		{"unavailable", onboarding.ErrUnavailable, 503},
		{"unknown dependency", errors.New("private backend error must not be exposed"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &mdmOnboardingServiceStub{statusError: tc.err}
			sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
			})
			router := chi.NewRouter()
			if err := httpapi.MountMDMPushOnboardingRoutes(router, httpapi.MDMPushOnboardingRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, pushStatusRequest(t.Context()))
			if recorder.Code != tc.code || service.statuses != 1 {
				t.Fatalf("code=%d calls=%d", recorder.Code, service.statuses)
			}
			assertPushStatusFailure(t, pushStatusResponse{code: recorder.Code, header: recorder.Header(), body: recorder.Body.Bytes()}, tc.code)
			if strings.Contains(recorder.Body.String(), "private backend") {
				t.Fatal("raw dependency error leaked")
			}
		})
	}
}
