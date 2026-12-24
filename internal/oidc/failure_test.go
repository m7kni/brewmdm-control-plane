package oidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"golang.org/x/oauth2"
)

type authenticationRecord struct {
	Message            string `json:"msg"`
	Cause              string `json:"error.type"`
	Subsystem          string `json:"error.subsystem"`
	Route              string `json:"http.route"`
	ProviderStatusCode int    `json:"http.response.status_code"`
	ProviderErrorCode  string `json:"brewmdm.oauth.error_code"`
	// Raw is the whole line, so a test can assert nothing sensitive leaked.
	Raw string `json:"-"`
}

// captureAuthenticationRecords returns a context carrying a logger and a reader
// for the failure records it collected.
func captureAuthenticationRecords(t *testing.T) (context.Context, func() []authenticationRecord) {
	t.Helper()
	buffer := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return obs.WithLogger(context.Background(), logger), func() []authenticationRecord {
		var records []authenticationRecord
		for _, line := range strings.Split(strings.TrimSpace(buffer.String()), "\n") {
			if line == "" {
				continue
			}
			var record authenticationRecord
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatalf("decode log line %q: %v", line, err)
			}
			if record.Message == "brewmdm.authentication.failed" {
				record.Raw = line
				records = append(records, record)
			}
		}
		return records
	}
}

// captureAuthenticationCauses reads only the cause identifier. Assertions are
// on the cause: the record's shape is pinned once, in the obs package.
func captureAuthenticationCauses(t *testing.T) (context.Context, func() []string) {
	t.Helper()
	ctx, records := captureAuthenticationRecords(t)
	return ctx, func() []string {
		var causes []string
		for _, record := range records() {
			causes = append(causes, record.Cause)
		}
		return causes
	}
}

func onlyCause(t *testing.T, causes []string) string {
	t.Helper()
	if len(causes) != 1 {
		t.Fatalf("emitted causes = %v, want exactly one so a reader is not left guessing which branch fired", causes)
	}
	return causes[0]
}

func TestHTTPAuthenticationRejectionsEmitDistinctCausesWithoutChangingResponses(t *testing.T) {
	t.Parallel()

	for name, testCase := range map[string]struct {
		request func() *http.Request
		factory *httpAuthenticationFactoryStub
		status  int
		body    string
		cause   string
	}{
		"start rejects non-navigation headers": {
			request: func() *http.Request {
				return httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start", nil)
			},
			status: http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n",
			cause: "navigation-headers-rejected",
		},
		"start rejects an unexpected query": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start?next=%2Fdevices", nil)
				setNavigationRequest(request, "same-origin")
				return request
			},
			status: http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n",
			cause: "start-query-unexpected",
		},
		"start reports an unavailable active connection": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start", nil)
				setNavigationRequest(request, "same-origin")
				return request
			},
			factory: &httpAuthenticationFactoryStub{err: ErrUnavailable},
			status:  http.StatusServiceUnavailable, body: "{\"error\":\"authentication-unavailable\"}\n",
			cause: "active-authentication-unavailable",
		},
		"start reports an incomplete authorization request": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start", nil)
				setNavigationRequest(request, "same-origin")
				return request
			},
			factory: &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{begin: AuthorizationRequest{URL: "https://issuer.example.test/authorize"}}},
			status:  http.StatusServiceUnavailable, body: "{\"error\":\"authentication-unavailable\"}\n",
			cause: "authorization-request-incomplete",
		},
		"callback rejects non-navigation headers": {
			request: func() *http.Request {
				return httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value&code=code-value", nil)
			},
			status: http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n",
			cause: "callback-navigation-rejected",
		},
		"callback rejects an absent state": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=code-value", nil)
				setNavigationRequest(request, "cross-site")
				return request
			},
			status: http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n",
			cause: "callback-state-parameter-absent",
		},
		"callback rejects an absent code": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value", nil)
				setNavigationRequest(request, "cross-site")
				return request
			},
			status: http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n",
			cause: "callback-code-parameter-absent",
		},
		"callback rejects an unrecognised authorization-response parameter": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value&code=code-value&iss=https%3A%2F%2Fissuer.example.test", nil)
				setNavigationRequest(request, "cross-site")
				return request
			},
			status: http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n",
			cause: "callback-query-unexpected",
		},
		"callback rejects a missing correlation cookie": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value&code=code-value", nil)
				setNavigationRequest(request, "cross-site")
				return request
			},
			status: http.StatusUnauthorized, body: "{\"error\":\"authentication-unavailable\"}\n",
			cause: "correlation-cookie-absent",
		},
		"callback reports an unavailable active connection": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value&code=code-value", nil)
				setNavigationRequest(request, "cross-site")
				request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "browser-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
				return request
			},
			factory: &httpAuthenticationFactoryStub{err: ErrUnavailable},
			status:  http.StatusUnauthorized, body: "{\"error\":\"authentication-unavailable\"}\n",
			cause: "active-authentication-unavailable",
		},
		"callback reports an unusable minted session": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=state-value&code=code-value", nil)
				setNavigationRequest(request, "cross-site")
				request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "browser-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
				return request
			},
			factory: &httpAuthenticationFactoryStub{},
			status:  http.StatusUnauthorized, body: "{\"error\":\"authentication-unavailable\"}\n",
			cause: "general-session-invalid",
		},
		"owner read rejects non-browser headers": {
			request: func() *http.Request {
				return httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil)
			},
			status: http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n",
			cause: "owner-request-headers-rejected",
		},
		"owner read rejects absent credentials": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/oidc/connection", nil)
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "cors")
				return request
			},
			status: http.StatusUnauthorized, body: "{\"error\":\"authentication-unavailable\"}\n",
			cause: "owner-credentials-absent",
		},
		"owner mutation rejects non-browser headers": {
			request: func() *http.Request {
				return httptest.NewRequest(http.MethodPut, "/api/v1/oidc/admission", strings.NewReader("{}"))
			},
			status: http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n",
			cause: "owner-mutation-headers-rejected",
		},
		"owner mutation rejects an undecodable payload": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodPut, "/api/v1/oidc/admission", strings.NewReader(`{"jitEnabled":"yes"}`))
				setOwnerBrowserRequest(request)
				return request
			},
			status: http.StatusBadRequest, body: "{\"error\":\"invalid-request\"}\n",
			cause: "owner-mutation-payload-rejected",
		},
		"owner mutation reports a refused policy change": {
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodPut, "/api/v1/oidc/admission", strings.NewReader(validAdmissionUpdate))
				setOwnerBrowserRequest(request)
				return request
			},
			status: http.StatusConflict, body: "{\"error\":\"conflict\"}\n",
			cause: "configuration-mutation-failed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			factory := testCase.factory
			if factory == nil {
				factory = &httpAuthenticationFactoryStub{}
			}
			routes := testHTTPRoutes(t, &httpConfigurationStub{}, factory)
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

func TestCompletionPreflightRefusalsEmitDistinctCauses(t *testing.T) {
	t.Parallel()

	for name, testCase := range map[string]struct {
		complete            bool
		state, code, cookie string
		cause               string
	}{
		"incomplete completion dependencies": {
			state: "state", code: "code", cookie: "correlation",
			cause: "completion-dependencies-incomplete",
		},
		"absent authorization code": {
			complete: true, state: "state", code: "", cookie: "correlation",
			cause: "authorization-code-missing",
		},
		"malformed state": {
			complete: true, state: "not-a-presented-secret", code: "code", cookie: "correlation",
			cause: "state-parameter-malformed",
		},
		"malformed browser correlation": {
			complete: true, state: presentedTestSecret(t), code: "code", cookie: "not-a-presented-secret",
			cause: "browser-correlation-malformed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			service := &Service{}
			if testCase.complete {
				service = preflightService(t)
			}
			ctx, causes := captureAuthenticationCauses(t)
			session, err := service.CompleteAuthorization(ctx, testCase.state, testCase.code, testCase.cookie)
			if !errors.Is(err, ErrUnavailable) || err.Error() != ErrUnavailable.Error() {
				t.Fatalf("CompleteAuthorization() error = %v, want the bare public sentinel", err)
			}
			if session.ID != uuid.Nil {
				t.Fatalf("CompleteAuthorization() session = %#v", session)
			}
			if got := onlyCause(t, causes()); got != testCase.cause {
				t.Fatalf("cause = %q, want %q", got, testCase.cause)
			}
		})
	}
}

func TestBeginAuthorizationRefusalEmitsItsCause(t *testing.T) {
	t.Parallel()

	ctx, causes := captureAuthenticationCauses(t)
	if _, err := (&Service{}).BeginAuthorization(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("BeginAuthorization() error = %v", err)
	}
	if got := onlyCause(t, causes()); got != "initiation-dependencies-incomplete" {
		t.Fatalf("cause = %q, want initiation-dependencies-incomplete", got)
	}
}

// preflightService satisfies validCompletionDependencies without a reachable
// database, so the branches CompleteAuthorization decides before its first
// query can be driven without the container harness.
func preflightService(t *testing.T) *Service {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://preflight:preflight@127.0.0.1:1/preflight")
	if err != nil {
		t.Fatalf("build unreachable preflight pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return NewService(ServiceConfig{
		Pool: pool,
		Binding: ClientBinding{
			Issuer: "https://issuer.example.test", ClientID: "client",
			RedirectURI: "https://brewmdm.test/api/v1/auth/oidc/callback",
		},
		AttemptKeyReference: testAttemptKeyReference, AttemptKeyCustody: testAttemptKeyCustody(t),
		Random: rand.Reader, HTTPClient: &http.Client{}, SecretResolver: staticClientSecret("resolved-client-secret"),
		SessionMinter: preflightSessionMinter{}, Auditor: audit.NewPostgresAppender(), Admission: allowAuthorizationStart{},
	})
}

type preflightSessionMinter struct{}

func (preflightSessionMinter) MintGeneralSession(context.Context, pgx.Tx, uuid.UUID, uuid.UUID) (GeneralSession, error) {
	return GeneralSession{}, ErrUnavailable
}

func presentedTestSecret(t *testing.T) string {
	t.Helper()
	secret, err := generatePresentedSecret(rand.Reader, DefaultLimits().StateBytes)
	if err != nil {
		t.Fatalf("generatePresentedSecret() error = %v", err)
	}
	return secret
}

func TestTokenExchangeFailureRecordsOnlyBoundedProviderDetail(t *testing.T) {
	t.Parallel()

	for name, testCase := range map[string]struct {
		err        error
		status     int
		errorCode  obs.OAuthErrorCode
		wantStatus int
		wantCode   obs.OAuthErrorCode
	}{
		"RFC 6749 code and status are kept": {
			err: &oauth2.RetrieveError{
				Response: &http.Response{StatusCode: http.StatusUnauthorized},
				// Body and ErrorDescription are provider-controlled text and must
				// never reach the log.
				Body:             []byte(`{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}`),
				ErrorCode:        "invalid_client",
				ErrorDescription: "AADSTS7000215: Invalid client secret provided.",
			},
			wantStatus: http.StatusUnauthorized, wantCode: obs.OAuthErrorInvalidClient,
		},
		"non-conforming provider code is dropped, status is kept": {
			err: &oauth2.RetrieveError{
				Response:  &http.Response{StatusCode: http.StatusBadRequest},
				ErrorCode: "AADSTS900023",
			},
			wantStatus: http.StatusBadRequest,
		},
		"transport failure carries no provider detail": {
			err: errors.New("dial tcp: lookup login.microsoftonline.com: no such host"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var failure authenticationFailure
			if !errors.As(tokenExchangeFailure(testCase.err), &failure) {
				t.Fatal("tokenExchangeFailure() did not produce a tagged failure")
			}
			if failure.cause != obs.CauseTokenExchangeFailed {
				t.Fatalf("cause = %q", failure.cause)
			}
			if failure.providerStatusCode != testCase.wantStatus || failure.providerErrorCode != testCase.wantCode {
				t.Fatalf("provider detail = %d %q, want %d %q", failure.providerStatusCode, failure.providerErrorCode, testCase.wantStatus, testCase.wantCode)
			}
		})
	}
}
