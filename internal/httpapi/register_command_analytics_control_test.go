package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

const commandAnalyticsControlOrigin = "https://console.example.test"

type commandAnalyticsControlSessionStub struct {
	session auth.Session
	err     error
}

func (stub commandAnalyticsControlSessionStub) PairedGeneralSession(*http.Request) (auth.Session, error) {
	return stub.session, stub.err
}

type commandAnalyticsControlServiceStub struct {
	enabled bool
	calls   int
	reads   int
	err     error
}

func (stub *commandAnalyticsControlServiceStub) UserOriginEnabled(_ context.Context, userID, sessionID string) (bool, error) {
	stub.reads++
	if userID == "" || sessionID == "" {
		return false, errors.New("missing authority identifiers")
	}
	return stub.enabled, stub.err
}

func TestCommandAnalyticsControlReadIsOwnerAuthorizedAndReturnsPersistedState(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name       string
		enabled    bool
		sessionErr error
		serviceErr error
		want       int
		reads      int
	}{
		{name: "enabled", enabled: true, want: http.StatusOK, reads: 1},
		{name: "disabled", want: http.StatusOK, reads: 1},
		{name: "unpaired", sessionErr: auth.ErrSessionUnavailable, want: http.StatusUnauthorized},
		{name: "non-owner", serviceErr: auth.ErrOwnerSessionForbidden, want: http.StatusForbidden, reads: 1},
		{name: "stale owner", serviceErr: auth.ErrOwnerSessionUnavailable, want: http.StatusUnauthorized, reads: 1},
		{name: "database unavailable", serviceErr: errors.New("database unavailable"), want: http.StatusServiceUnavailable, reads: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &commandAnalyticsControlServiceStub{enabled: test.enabled, err: test.serviceErr}
			router := commandAnalyticsControlTestRouter(t, commandAnalyticsControlSessionStub{session: auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222"}, err: test.sessionErr}, service)
			request := httptest.NewRequest(http.MethodGet, "/api/v1/command-analytics/user-origin/control", nil)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want || service.reads != test.reads {
				t.Fatalf("status=%d reads=%d body=%s", response.Code, service.reads, response.Body.String())
			}
			if test.want == http.StatusOK && strings.TrimSpace(response.Body.String()) != map[bool]string{true: `{"enabled":true}`, false: `{"enabled":false}`}[test.enabled] {
				t.Fatalf("read body=%s", response.Body.String())
			}
			if test.want == http.StatusOK && response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("successful Owner control read cache policy=%q", response.Header().Get("Cache-Control"))
			}
		})
	}
}

func (stub *commandAnalyticsControlServiceStub) SetUserOriginEnabled(_ context.Context, enabled bool, userID, sessionID string) error {
	stub.enabled = enabled
	stub.calls++
	if userID == "" || sessionID == "" {
		return errors.New("missing authority identifiers")
	}
	return stub.err
}

func TestCommandAnalyticsControlClassifiesAuthenticationAuthorizationAndDependencyFailures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		sessionErr error
		serviceErr error
		want       int
		wantCalls  int
	}{
		{name: "unpaired session", sessionErr: auth.ErrSessionUnavailable, want: http.StatusUnauthorized},
		{name: "session dependency", sessionErr: errors.New("session database unavailable"), want: http.StatusServiceUnavailable},
		{name: "non-Owner", serviceErr: auth.ErrOwnerSessionForbidden, want: http.StatusForbidden, wantCalls: 1},
		{name: "authority changed", serviceErr: auth.ErrOwnerSessionUnavailable, want: http.StatusUnauthorized, wantCalls: 1},
		{name: "dependency", serviceErr: errors.New("database unavailable"), want: http.StatusServiceUnavailable, wantCalls: 1},
		{name: "Owner", want: http.StatusNoContent, wantCalls: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &commandAnalyticsControlServiceStub{err: test.serviceErr}
			router := commandAnalyticsControlTestRouter(t, commandAnalyticsControlSessionStub{session: auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222"}, err: test.sessionErr}, service)
			response := serveCommandAnalyticsControl(router, `{"enabled":false}`)
			if response.Code != test.want || service.calls != test.wantCalls {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, service.calls, response.Body.String())
			}
			if service.calls == 1 && service.enabled {
				t.Fatal("service did not receive enabled=false")
			}
		})
	}
}

func TestCommandAnalyticsControlRejectsMalformedOrNonExactRequestsBeforeMutation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		body   string
		mutate func(*http.Request)
	}{
		{name: "missing enabled", body: `{}`},
		{name: "wrong enabled type", body: `{"enabled":"false"}`},
		{name: "null enabled", body: `{"enabled":null}`},
		{name: "unknown field", body: `{"enabled":false,"extra":true}`},
		{name: "duplicate enabled", body: `{"enabled":false,"enabled":true}`},
		{name: "trailing JSON", body: `{"enabled":false} {}`},
		{name: "content encoding", body: `{"enabled":false}`, mutate: func(request *http.Request) { request.Header.Set("Content-Encoding", "identity") }},
		{name: "idempotency key", body: `{"enabled":false}`, mutate: func(request *http.Request) { request.Header.Set("Idempotency-Key", "not-accepted") }},
		{name: "query", body: `{"enabled":false}`, mutate: func(request *http.Request) { request.URL.RawQuery = "enabled=false" }},
		{name: "wrong origin", body: `{"enabled":false}`, mutate: func(request *http.Request) { request.Header.Set("Origin", "https://other.example.test") }},
		{name: "missing fetch metadata", body: `{"enabled":false}`, mutate: func(request *http.Request) { request.Header.Del("Sec-Fetch-Site") }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &commandAnalyticsControlServiceStub{}
			router := commandAnalyticsControlTestRouter(t, commandAnalyticsControlSessionStub{}, service)
			request := newCommandAnalyticsControlRequest(test.body)
			if test.mutate != nil {
				test.mutate(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || service.calls != 0 {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, service.calls, response.Body.String())
			}
		})
	}
}

func TestCommandAnalyticsControlOpenAPIAdvertisesFrozenContract(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addCommandAnalyticsControlOpenAPI(document, &CommandAnalyticsControlRoutesConfig{})
	path, ok := document["paths"].(map[string]any)["/api/v1/command-analytics/user-origin/control"].(map[string]any)
	if !ok {
		t.Fatal("control path missing")
	}
	if _, ok := path["put"].(map[string]any); !ok {
		t.Fatal("control PUT missing")
	}
	get, ok := path["get"].(map[string]any)
	if !ok {
		t.Fatal("control GET missing")
	}
	responses, ok := get["responses"].(map[string]any)
	if !ok || responses["200"] == nil || responses["403"] == nil {
		t.Fatal("control GET state and forbidden responses missing")
	}
}

func commandAnalyticsControlTestRouter(t *testing.T, sessions CommandAnalyticsControlSessions, service CommandAnalyticsControlService) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := registerCommandAnalyticsControlRoutes(router, &CommandAnalyticsControlRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: commandAnalyticsControlOrigin}); err != nil {
		t.Fatal(err)
	}
	return router
}

func serveCommandAnalyticsControl(router chi.Router, body string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	router.ServeHTTP(response, newCommandAnalyticsControlRequest(body))
	return response
}

func newCommandAnalyticsControlRequest(body string) *http.Request {
	request := httptest.NewRequest(http.MethodPut, "/api/v1/command-analytics/user-origin/control", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", commandAnalyticsControlOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	return request
}
