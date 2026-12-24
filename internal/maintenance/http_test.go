package maintenance

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const healthHTTPTestOrigin = "https://control.example.test"

type healthReaderFunc func(context.Context, string, string) (HealthView, error)

func (fn healthReaderFunc) Read(ctx context.Context, userID, sessionID string) (HealthView, error) {
	return fn(ctx, userID, sessionID)
}

type healthSessionAuthorizerFunc func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (fn healthSessionAuthorizerFunc) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	return fn(ctx, sessionToken, csrfToken, scope)
}

func TestMaintenanceHealthHTTPReturnsExactSecretFreeView(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := healthHTTPTestCredentials()
	session := healthHTTPTestSession()
	completedAt := time.Date(2026, time.August, 9, 1, 2, 3, 0, time.UTC)
	failedAt := time.Date(2026, time.August, 9, 2, 3, 4, 0, time.UTC)
	view := HealthView{Domains: []HealthDomain{{
		Domain: "invitation", ReceiptState: "recorded", LastCompletedAt: &completedAt, CursorState: "scheduled", LeaseState: "none", DueState: "scheduled", LastErrorClass: "none", BacklogState: "not-indicated",
	}, {
		Domain: "quota", ReceiptState: "absent", CursorState: "run-attached", LeaseState: "active", DueState: "due", LastErrorClass: "task-failed", LastErrorAt: &failedAt, BacklogState: "unknown",
	}}}
	var authorizeCalls, healthCalls int
	handler := newHealthHTTPHandlerForTest(t, healthSessionAuthorizerFunc(func(_ context.Context, gotSession, gotCSRF []byte, scope authz.SessionScope) (auth.Session, error) {
		authorizeCalls++
		if !bytes.Equal(gotSession, sessionToken) || !bytes.Equal(gotCSRF, csrfToken) || scope != auth.GeneralSession {
			t.Fatalf("session credentials/scope = %x %x %q", gotSession, gotCSRF, scope)
		}
		return session, nil
	}), healthReaderFunc(func(_ context.Context, userID, sessionID string) (HealthView, error) {
		healthCalls++
		if userID != session.UserID || sessionID != session.ID {
			t.Fatalf("health identity = %q %q, want %q %q", userID, sessionID, session.UserID, session.ID)
		}
		return view, nil
	}))

	response := httptest.NewRecorder()
	handler.GetHealth(response, healthHTTPTestRequest(http.MethodGet, sessionToken, csrfToken))

	want := `{"domains":[{"domain":"invitation","receiptState":"recorded","lastCompletedAt":"2026-08-09T01:02:03Z","cursorState":"scheduled","leaseState":"none","dueState":"scheduled","lastErrorClass":"none","lastErrorAt":null,"backlogState":"not-indicated"},{"domain":"quota","receiptState":"absent","lastCompletedAt":null,"cursorState":"run-attached","leaseState":"active","dueState":"due","lastErrorClass":"task-failed","lastErrorAt":"2026-08-09T02:03:04Z","backlogState":"unknown"}]}` + "\n"
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" || response.Body.String() != want {
		t.Fatalf("response = %d headers=%#v body=%q", response.Code, response.Header(), response.Body.String())
	}
	if strings.Contains(response.Body.String(), session.ID) || strings.Contains(response.Body.String(), session.UserID) || strings.Contains(response.Body.String(), base64.RawURLEncoding.EncodeToString(sessionToken)) || strings.Contains(response.Body.String(), base64.RawURLEncoding.EncodeToString(csrfToken)) {
		t.Fatalf("health response leaked browser authority or identity: %q", response.Body.String())
	}
	if authorizeCalls != 1 || healthCalls != 1 {
		t.Fatalf("calls authorize=%d health=%d", authorizeCalls, healthCalls)
	}
}

func TestMaintenanceHealthHTTPRejectsHostileGETBeforeAuthentication(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := healthHTTPTestCredentials()
	authorizeCalls, healthCalls := 0, 0
	handler := newHealthHTTPHandlerForTest(t, healthSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		authorizeCalls++
		return healthHTTPTestSession(), nil
	}), healthReaderFunc(func(context.Context, string, string) (HealthView, error) {
		healthCalls++
		return HealthView{}, nil
	}))

	for _, candidate := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "non GET", mutate: func(request *http.Request) { request.Method = http.MethodPost }},
		{name: "missing fetch site", mutate: func(request *http.Request) { request.Header.Del("Sec-Fetch-Site") }},
		{name: "duplicate fetch mode", mutate: func(request *http.Request) { request.Header.Add("Sec-Fetch-Mode", "cors") }},
		{name: "cross site", mutate: func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{name: "cross origin", mutate: func(request *http.Request) { request.Header.Set("Origin", "https://attacker.example") }},
		{name: "duplicate origin", mutate: func(request *http.Request) {
			request.Header.Set("Origin", healthHTTPTestOrigin)
			request.Header.Add("Origin", healthHTTPTestOrigin)
		}},
		{name: "query", mutate: func(request *http.Request) { request.URL.RawQuery = "forged=true" }},
		{name: "forced empty query", mutate: func(request *http.Request) { request.URL.ForceQuery = true }},
		{name: "body", mutate: func(request *http.Request) {
			request.Body = io.NopCloser(strings.NewReader("{}"))
			request.ContentLength = 2
		}},
		{name: "empty body framing", mutate: func(request *http.Request) { request.Body = io.NopCloser(strings.NewReader("")) }},
		{name: "transfer encoding", mutate: func(request *http.Request) { request.TransferEncoding = []string{"chunked"} }},
		{name: "content type", mutate: func(request *http.Request) { request.Header.Set("Content-Type", "application/json") }},
		{name: "content encoding", mutate: func(request *http.Request) { request.Header.Set("Content-Encoding", "gzip") }},
		{name: "idempotency", mutate: func(request *http.Request) { request.Header.Set("Idempotency-Key", "not-allowed") }},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := healthHTTPTestRequest(http.MethodGet, sessionToken, csrfToken)
			candidate.mutate(request)
			response := httptest.NewRecorder()
			handler.GetHealth(response, request)
			if response.Code != http.StatusBadRequest || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" || response.Body.String() != `{"error":"invalid-request"}`+"\n" {
				t.Fatalf("response = %d headers=%#v body=%q", response.Code, response.Header(), response.Body.String())
			}
		})
	}
	if authorizeCalls != 0 || healthCalls != 0 {
		t.Fatalf("hostile requests reached authorize=%d health=%d", authorizeCalls, healthCalls)
	}
}

func TestMaintenanceHealthHTTPRequiresPairedGeneralSessionAndCSRF(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := healthHTTPTestCredentials()
	authorizeCalls, healthCalls := 0, 0
	handler := newHealthHTTPHandlerForTest(t, healthSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		authorizeCalls++
		return healthHTTPTestSession(), nil
	}), healthReaderFunc(func(context.Context, string, string) (HealthView, error) {
		healthCalls++
		return HealthView{}, nil
	}))

	for _, candidate := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "missing session cookie", mutate: func(request *http.Request) {
			request.Header.Set("Cookie", "__Host-brewmdm-csrf="+base64.RawURLEncoding.EncodeToString(csrfToken))
		}},
		{name: "duplicate session cookie", mutate: func(request *http.Request) {
			request.Header.Add("Cookie", "; __Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(sessionToken))
		}},
		{name: "missing csrf header", mutate: func(request *http.Request) { request.Header.Del("X-CSRF-Token") }},
		{name: "duplicate csrf header", mutate: func(request *http.Request) {
			request.Header.Add("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
		}},
		{name: "mismatched csrf", mutate: func(request *http.Request) {
			request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, len(csrfToken))))
		}},
		{name: "invalid session presentation", mutate: func(request *http.Request) {
			request.Header.Set("Cookie", "__Host-brewmdm-session=not-base64; __Host-brewmdm-csrf="+base64.RawURLEncoding.EncodeToString(csrfToken))
		}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := healthHTTPTestRequest(http.MethodGet, sessionToken, csrfToken)
			candidate.mutate(request)
			response := httptest.NewRecorder()
			handler.GetHealth(response, request)
			if response.Code != http.StatusUnauthorized || response.Body.String() != `{"error":"unauthorized"}`+"\n" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response = %d headers=%#v body=%q", response.Code, response.Header(), response.Body.String())
			}
		})
	}
	if authorizeCalls != 0 || healthCalls != 0 {
		t.Fatalf("invalid browser authority reached authorize=%d health=%d", authorizeCalls, healthCalls)
	}
}

func TestMaintenanceHealthHTTPMapsClosedFailuresWithoutLeakage(t *testing.T) {
	t.Parallel()

	for _, candidate := range []struct {
		name       string
		session    auth.Session
		sessionErr error
		healthErr  error
		wantStatus int
		wantBody   string
	}{
		{name: "session refused", session: healthHTTPTestSession(), sessionErr: auth.ErrSessionUnavailable, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "session backend down", session: healthHTTPTestSession(), sessionErr: errors.New("session backend secret"), wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"unavailable"}`},
		{name: "session scope substitution", session: auth.Session{ID: healthHTTPTestSession().ID, UserID: healthHTTPTestSession().UserID, Scope: authz.SessionScope("recovery")}, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "forbidden", session: healthHTTPTestSession(), healthErr: ErrHealthForbidden, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "unavailable", session: healthHTTPTestSession(), healthErr: errors.New("maintenance row contents: sensitive"), wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"unavailable"}`},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			sessionToken, csrfToken := healthHTTPTestCredentials()
			healthCalls := 0
			handler := newHealthHTTPHandlerForTest(t, healthSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return candidate.session, candidate.sessionErr
			}), healthReaderFunc(func(context.Context, string, string) (HealthView, error) {
				healthCalls++
				return HealthView{}, candidate.healthErr
			}))
			response := httptest.NewRecorder()
			handler.GetHealth(response, healthHTTPTestRequest(http.MethodGet, sessionToken, csrfToken))
			if response.Code != candidate.wantStatus || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" || response.Body.String() != candidate.wantBody+"\n" {
				t.Fatalf("response = %d headers=%#v body=%q", response.Code, response.Header(), response.Body.String())
			}
			if strings.Contains(response.Body.String(), "secret") || strings.Contains(response.Body.String(), "sensitive") {
				t.Fatalf("failure leaked implementation detail: %q", response.Body.String())
			}
			if candidate.sessionErr != nil || candidate.session.Scope != auth.GeneralSession {
				if healthCalls != 0 {
					t.Fatalf("unauthorized session reached health reader %d times", healthCalls)
				}
			} else if healthCalls != 1 {
				t.Fatalf("authorized request called health reader %d times", healthCalls)
			}
		})
	}
}

func TestNewMaintenanceHealthHTTPHandlerRequiresCompleteDependencies(t *testing.T) {
	t.Parallel()

	sessions := healthSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{}, nil
	})
	reader := healthReaderFunc(func(context.Context, string, string) (HealthView, error) { return HealthView{}, nil })
	for _, config := range []HTTPConfig{
		{Health: reader, ExpectedOrigin: healthHTTPTestOrigin},
		{Sessions: sessions, ExpectedOrigin: healthHTTPTestOrigin},
		{Sessions: sessions, Health: reader, ExpectedOrigin: "http://control.example.test"},
	} {
		if handler, err := NewHTTPHandler(config); err == nil || handler != nil {
			t.Fatalf("NewHTTPHandler(%#v) = %#v, %v", config, handler, err)
		}
	}
}

func newHealthHTTPHandlerForTest(t *testing.T, sessions healthSessionAuthorizerFunc, reader healthReaderFunc) *HTTPHandler {
	t.Helper()
	handler, err := NewHTTPHandler(HTTPConfig{Sessions: sessions, Health: reader, ExpectedOrigin: healthHTTPTestOrigin})
	if err != nil {
		t.Fatalf("new maintenance health HTTP handler: %v", err)
	}
	return handler
}

func healthHTTPTestCredentials() ([]byte, []byte) {
	return bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)), bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
}

func healthHTTPTestSession() auth.Session {
	return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
}

func healthHTTPTestRequest(method string, sessionToken, csrfToken []byte) *http.Request {
	request := httptest.NewRequest(method, "/api/v1/maintenance/health", nil)
	csrf := base64.RawURLEncoding.EncodeToString(csrfToken)
	request.Header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(sessionToken)+"; __Host-brewmdm-csrf="+csrf)
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	return request
}
