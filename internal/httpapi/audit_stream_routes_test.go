package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auditstream"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type auditStreamServiceStub struct {
	input   auditstream.Input
	actor   string
	state   auditstream.State
	deleted bool
	err     error
}

func (stub *auditStreamServiceStub) view() auditstream.View {
	return auditstream.View{Kind: auditstream.KindHTTPS, Host: "logs.example.test", HasPath: true, HasSecret: true, State: auditstream.StateActive}
}
func (stub *auditStreamServiceStub) Get(context.Context) (auditstream.View, error) {
	return stub.view(), stub.err
}
func (stub *auditStreamServiceStub) Configure(_ context.Context, session auth.Session, input auditstream.Input) (auditstream.View, error) {
	stub.actor, stub.input = session.UserID, input
	return stub.view(), stub.err
}
func (stub *auditStreamServiceStub) SetState(_ context.Context, actor string, state auditstream.State) (auditstream.View, error) {
	stub.actor, stub.state = actor, state
	return stub.view(), stub.err
}
func (stub *auditStreamServiceStub) Delete(_ context.Context, actor string) error {
	stub.actor, stub.deleted = actor, true
	return stub.err
}

func streamRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Origin", "https://console.example.test")
	request.Header.Set("X-CSRF-Token", "test-csrf-token")
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: "test-csrf-token", Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie is intentionally browser-readable.
	return request
}

func streamRouter(t *testing.T, stream AuditStreamService) (*chi.Mux, *auditExportSessionStub) {
	t.Helper()
	sessions := &auditExportSessionStub{}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: &auditExportServiceStub{}, Stream: stream, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	return router, sessions
}

func TestAuditStreamRoutesAreOnlyMountedWithAService(t *testing.T) {
	t.Parallel()
	router, _ := streamRouter(t, nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, streamRequest(http.MethodGet, auditStreamPath, ""))
	if response.Code != http.StatusNotFound && response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status %d with no stream service", response.Code)
	}
}

func TestAuditStreamReadAndMutationsUseTheExportCapabilityAndTheSessionActor(t *testing.T) {
	t.Parallel()
	stub := &auditStreamServiceStub{}
	router, sessions := streamRouter(t, stub)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, streamRequest(http.MethodGet, auditStreamPath, ""))
	if response.Code != http.StatusOK || sessions.capability != authz.AuditExport || !strings.Contains(response.Body.String(), `"hasSecret":true`) || !strings.Contains(response.Body.String(), `"hasPath":true`) || strings.Contains(response.Body.String(), "/ingest") || strings.Contains(response.Body.String(), "secret\":\"") {
		t.Fatalf("get: %d %s capability %q", response.Code, response.Body.String(), sessions.capability)
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, streamRequest(http.MethodPut, auditStreamPath, `{"kind":"https","endpoint":"https://logs.example.test/ingest","secret":"SYNTHETIC-SECRET"}`))
	if response.Code != http.StatusOK || stub.actor != "7fa55824-4251-4bd9-99a8-e087c293e474" || stub.input.Secret != "SYNTHETIC-SECRET" || stub.input.Kind != auditstream.KindHTTPS {
		t.Fatalf("put: %d %s %+v", response.Code, response.Body.String(), stub.input)
	}
	if strings.Contains(response.Body.String(), "SYNTHETIC-SECRET") || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("put response discloses the secret or is cacheable: %s", response.Body.String())
	}

	for path, want := range map[string]auditstream.State{auditStreamPath + "/pause": auditstream.StatePaused, auditStreamPath + "/resume": auditstream.StateActive} {
		response = httptest.NewRecorder()
		router.ServeHTTP(response, streamRequest(http.MethodPost, path, ""))
		if response.Code != http.StatusOK || stub.state != want {
			t.Fatalf("%s: %d state %q", path, response.Code, stub.state)
		}
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, streamRequest(http.MethodDelete, auditStreamPath, ""))
	if response.Code != http.StatusNoContent || !stub.deleted || stub.actor != "7fa55824-4251-4bd9-99a8-e087c293e474" {
		t.Fatalf("delete: %d", response.Code)
	}
}

func TestAuditStreamMutationsRefuseMalformedRequests(t *testing.T) {
	t.Parallel()
	stub := &auditStreamServiceStub{}
	router, _ := streamRouter(t, stub)
	good := `{"kind":"https","endpoint":"https://logs.example.test/","secret":"s"}`
	cases := []struct {
		name    string
		request func() *http.Request
	}{
		{"unknown member", func() *http.Request {
			return streamRequest(http.MethodPut, auditStreamPath, `{"kind":"https","endpoint":"https://logs.example.test/","other":1}`)
		}},
		{"trailing data", func() *http.Request { return streamRequest(http.MethodPut, auditStreamPath, good+good) }},
		{"wrong content type", func() *http.Request {
			request := streamRequest(http.MethodPut, auditStreamPath, good)
			request.Header.Set("Content-Type", "text/plain")
			return request
		}},
		{"foreign origin", func() *http.Request {
			request := streamRequest(http.MethodPut, auditStreamPath, good)
			request.Header.Set("Origin", "https://evil.example.test")
			return request
		}},
		{"cross-site fetch", func() *http.Request {
			request := streamRequest(http.MethodPut, auditStreamPath, good)
			request.Header.Set("Sec-Fetch-Site", "cross-site")
			return request
		}},
		{"pause with a body", func() *http.Request { return streamRequest(http.MethodPost, auditStreamPath+"/pause", good) }},
		{"delete with a query", func() *http.Request { return streamRequest(http.MethodDelete, auditStreamPath+"?force=1", "") }},
		{"pause with an idempotency key", func() *http.Request {
			request := streamRequest(http.MethodPost, auditStreamPath+"/pause", "")
			request.Header.Set("Idempotency-Key", "0123456789abcdef")
			return request
		}},
	}
	for _, test := range cases {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, test.request())
		if response.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", test.name, response.Code)
		}
	}
	if stub.actor != "" || stub.deleted {
		t.Fatalf("a refused request reached the service: %+v", stub)
	}
}

func TestAuditStreamErrorsMapToClosedStatuses(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		err  error
		want int
	}{{auditstream.ErrInvalid, http.StatusBadRequest}, {auditstream.ErrNotFound, http.StatusNotFound}, {auditstream.ErrUnavailable, http.StatusServiceUnavailable}} {
		router, _ := streamRouter(t, &auditStreamServiceStub{err: test.err})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, streamRequest(http.MethodGet, auditStreamPath, ""))
		if response.Code != test.want {
			t.Errorf("%v: status %d, want %d", test.err, response.Code, test.want)
		}
	}
}

func TestAuditStreamConfigureNeedingStepUpIs403StepUpRequired(t *testing.T) {
	t.Parallel()
	router, _ := streamRouter(t, &auditStreamServiceStub{err: auditstream.ErrStepUpRequired})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, streamRequest(http.MethodPut, auditStreamPath, `{"kind":"https","endpoint":"https://logs.example.test/","secret":"s"}`))
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), `"error":"step-up-required"`) || strings.Contains(response.Body.String(), "forbidden") {
		t.Fatalf("status %d body %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the step-up refusal must not be cacheable")
	}
}

// The shared console client marks every POST as JSON even without a body.
func TestAuditStreamPauseAcceptsAnEmptyJSONPostAndRefusesOtherContentTypes(t *testing.T) {
	t.Parallel()
	stub := &auditStreamServiceStub{}
	router, _ := streamRouter(t, stub)
	request := streamRequest(http.MethodPost, auditStreamPath+"/pause", "")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || stub.state != auditstream.StatePaused {
		t.Fatalf("empty JSON post: %d", response.Code)
	}
	other := streamRequest(http.MethodPost, auditStreamPath+"/resume", "")
	other.Header.Set("Content-Type", "text/plain")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, other)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("text/plain post: %d", response.Code)
	}
}
