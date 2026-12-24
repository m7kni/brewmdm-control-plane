package quota

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const quotaHTTPTestOrigin = "https://control.example.test"

type quotaStatusReaderFunc func(context.Context, auth.Session) (AdmissionQuotaStatusView, error)

func (fn quotaStatusReaderFunc) AdmissionQuotaStatus(ctx context.Context, session auth.Session) (AdmissionQuotaStatusView, error) {
	return fn(ctx, session)
}

type quotaOwnerAuthorizerFunc func(context.Context, auth.Session) (bool, error)

func (fn quotaOwnerAuthorizerFunc) AuthorizeOwner(ctx context.Context, session auth.Session) (bool, error) {
	return fn(ctx, session)
}

type quotaSessionAuthorizerFunc func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (fn quotaSessionAuthorizerFunc) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	return fn(ctx, sessionToken, csrfToken, scope)
}

func TestAdmissionQuotaHTTPReturnsClosedNonNumericOwnerProjection(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := quotaHTTPTestCredentials()
	session := quotaHTTPTestSession()
	retryAt := time.Date(2026, time.August, 5, 13, 45, 0, 0, time.UTC)
	var sessionCalls, ownerCalls, statusCalls int
	handler := newQuotaHTTPHandlerForTest(t, quotaSessionAuthorizerFunc(func(_ context.Context, gotSessionToken, gotCSRFToken []byte, scope authz.SessionScope) (auth.Session, error) {
		sessionCalls++
		if !bytes.Equal(gotSessionToken, sessionToken) || !bytes.Equal(gotCSRFToken, csrfToken) || scope != auth.GeneralSession {
			t.Fatalf("session credentials/scope = %x %x %q", gotSessionToken, gotCSRFToken, scope)
		}
		return session, nil
	}), quotaOwnerAuthorizerFunc(func(_ context.Context, got auth.Session) (bool, error) {
		ownerCalls++
		if got != session {
			t.Fatalf("owner session = %#v, want %#v", got, session)
		}
		return true, nil
	}), quotaStatusReaderFunc(func(_ context.Context, got auth.Session) (AdmissionQuotaStatusView, error) {
		statusCalls++
		if got != session {
			t.Fatalf("status session = %#v, want %#v", got, session)
		}
		return AdmissionQuotaStatusView{Items: []AdmissionQuotaStatus{
			{Surface: AdmissionQuotaSurfaceOIDCAuthorization, State: AdmissionQuotaStateCooldown, RetryAt: &retryAt},
		}}, nil
	}))

	request := quotaHTTPTestRequest(http.MethodGet, sessionToken, csrfToken)
	response := httptest.NewRecorder()
	handler.GetAdmissionQuotas(response, request)

	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("response = %d headers=%#v body=%s", response.Code, response.Header(), response.Body.String())
	}
	want := `{"items":[{"surface":"oidc-authorization","state":"cooldown","retryAt":"2026-08-05T13:45:00Z"}]}` + "\n"
	if got := response.Body.String(); got != want {
		t.Fatalf("response body = %s, want %s", got, want)
	}
	if strings.Contains(response.Body.String(), "token") || strings.Contains(response.Body.String(), "burst") || strings.Contains(response.Body.String(), "spend") || strings.Contains(response.Body.String(), "availableTokens") {
		t.Fatalf("quota response exposed internal budget material: %s", response.Body.String())
	}
	if sessionCalls != 1 || ownerCalls != 1 || statusCalls != 1 {
		t.Fatalf("calls session=%d owner=%d status=%d", sessionCalls, ownerCalls, statusCalls)
	}
}

func TestAdmissionQuotaHTTPRejectsHostileGETBeforeAuthentication(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := quotaHTTPTestCredentials()
	authCalls, ownerCalls, statusCalls := 0, 0, 0
	handler := newQuotaHTTPHandlerForTest(t, quotaSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		authCalls++
		return quotaHTTPTestSession(), nil
	}), quotaOwnerAuthorizerFunc(func(context.Context, auth.Session) (bool, error) {
		ownerCalls++
		return false, nil
	}), quotaStatusReaderFunc(func(context.Context, auth.Session) (AdmissionQuotaStatusView, error) {
		statusCalls++
		return AdmissionQuotaStatusView{}, nil
	}))

	for _, candidate := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "missing fetch metadata", mutate: func(request *http.Request) { request.Header.Del("Sec-Fetch-Site") }},
		{name: "cross-site fetch", mutate: func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{name: "navigate fetch", mutate: func(request *http.Request) { request.Header.Set("Sec-Fetch-Mode", "navigate") }},
		{name: "cross origin", mutate: func(request *http.Request) { request.Header.Set("Origin", "https://attacker.example") }},
		{name: "duplicate origin", mutate: func(request *http.Request) {
			request.Header.Set("Origin", quotaHTTPTestOrigin)
			request.Header.Add("Origin", quotaHTTPTestOrigin)
		}},
		{name: "content type", mutate: func(request *http.Request) { request.Header.Set("Content-Type", "application/json") }},
		{name: "content encoding", mutate: func(request *http.Request) { request.Header.Set("Content-Encoding", "gzip") }},
		{name: "idempotency", mutate: func(request *http.Request) { request.Header.Set("Idempotency-Key", "not-allowed") }},
		{name: "query selector", mutate: func(request *http.Request) { request.URL.RawQuery = "organizationId=forged" }},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := quotaHTTPTestRequest(http.MethodGet, sessionToken, csrfToken)
			candidate.mutate(request)
			response := httptest.NewRecorder()
			handler.GetAdmissionQuotas(response, request)
			if response.Code != http.StatusBadRequest || response.Body.String() != `{"error":"invalid-request"}`+"\n" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response = %d %#v %q", response.Code, response.Header(), response.Body.String())
			}
		})
	}
	if authCalls != 0 || ownerCalls != 0 || statusCalls != 0 {
		t.Fatalf("hostile requests reached session=%d owner=%d status=%d", authCalls, ownerCalls, statusCalls)
	}
}

func TestAdmissionQuotaHTTPPreservesClosedFailureClasses(t *testing.T) {
	t.Parallel()

	for _, candidate := range []struct {
		name       string
		sessionErr error
		owner      bool
		ownerErr   error
		statusErr  error
		status     AdmissionQuotaStatusView
		wantStatus int
		wantBody   string
	}{
		{name: "session refused", sessionErr: auth.ErrSessionUnavailable, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "session backend down", sessionErr: errors.New("session backend"), wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"unavailable"}`},
		{name: "owner denied", owner: false, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "owner unavailable", owner: true, ownerErr: errors.New("authority backend"), wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"unavailable"}`},
		{name: "status unavailable", owner: true, statusErr: errors.New("quota backend"), wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"unavailable"}`},
		{name: "invalid status projection", owner: true, status: AdmissionQuotaStatusView{Items: []AdmissionQuotaStatus{{Surface: "magic-link-request", State: AdmissionQuotaStateAvailable}}}, wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"unavailable"}`},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			sessionToken, csrfToken := quotaHTTPTestCredentials()
			statusCalls := 0
			handler := newQuotaHTTPHandlerForTest(t, quotaSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return quotaHTTPTestSession(), candidate.sessionErr
			}), quotaOwnerAuthorizerFunc(func(context.Context, auth.Session) (bool, error) {
				return candidate.owner, candidate.ownerErr
			}), quotaStatusReaderFunc(func(context.Context, auth.Session) (AdmissionQuotaStatusView, error) {
				statusCalls++
				return candidate.status, candidate.statusErr
			}))
			response := httptest.NewRecorder()
			handler.GetAdmissionQuotas(response, quotaHTTPTestRequest(http.MethodGet, sessionToken, csrfToken))
			if response.Code != candidate.wantStatus || response.Body.String() != candidate.wantBody+"\n" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response = %d %#v %q", response.Code, response.Header(), response.Body.String())
			}
			if candidate.sessionErr != nil && statusCalls != 0 {
				t.Fatalf("session failure reached status reader %d times", statusCalls)
			}
		})
	}
}

func TestAdmissionQuotaHTTPRejectsNonGET(t *testing.T) {
	t.Parallel()

	sessionToken, csrfToken := quotaHTTPTestCredentials()
	handler := newQuotaHTTPHandlerForTest(t, quotaSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		t.Fatal("wrong method reached session authorization")
		return auth.Session{}, nil
	}), quotaOwnerAuthorizerFunc(func(context.Context, auth.Session) (bool, error) {
		t.Fatal("wrong method reached owner authorization")
		return false, nil
	}), quotaStatusReaderFunc(func(context.Context, auth.Session) (AdmissionQuotaStatusView, error) {
		t.Fatal("wrong method reached quota status")
		return AdmissionQuotaStatusView{}, nil
	}))
	response := httptest.NewRecorder()
	handler.GetAdmissionQuotas(response, quotaHTTPTestRequest(http.MethodPost, sessionToken, csrfToken))
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodGet || response.Body.String() != `{"error":"method-not-allowed"}`+"\n" {
		t.Fatalf("response = %d %#v %q", response.Code, response.Header(), response.Body.String())
	}
}

func newQuotaHTTPHandlerForTest(t *testing.T, sessions quotaSessionAuthorizerFunc, owners quotaOwnerAuthorizerFunc, status quotaStatusReaderFunc) *HTTPHandler {
	t.Helper()
	handler, err := NewHTTPHandler(HTTPConfig{Sessions: sessions, OwnerAuthorizer: owners, Status: status, ExpectedOrigin: quotaHTTPTestOrigin})
	if err != nil {
		t.Fatalf("new quota HTTP handler: %v", err)
	}
	return handler
}

func quotaHTTPTestCredentials() ([]byte, []byte) {
	return bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)), bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
}

func quotaHTTPTestSession() auth.Session {
	return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
}

func quotaHTTPTestRequest(method string, sessionToken, csrfToken []byte) *http.Request {
	request := httptest.NewRequest(method, "/api/v1/admission/quotas", nil)
	csrf := base64.RawURLEncoding.EncodeToString(csrfToken)
	request.Header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(sessionToken)+"; __Host-brewmdm-csrf="+csrf)
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	return request
}
