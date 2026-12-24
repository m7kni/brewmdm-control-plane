package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type readinessFunc func(context.Context) error

func (fn readinessFunc) Ready(ctx context.Context) error { return fn(ctx) }

func TestFoundationRoutesAndMethods(t *testing.T) {
	t.Parallel()

	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test-release",
		Ready:          readinessFunc(func(context.Context) error { return nil }),
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}

	tests := []struct {
		method string
		path   string
		status int
	}{
		{method: http.MethodGet, path: "/healthz", status: http.StatusOK},
		{method: http.MethodGet, path: "/readyz", status: http.StatusOK},
		{method: http.MethodGet, path: "/api/v1/system/info", status: http.StatusOK},
		{method: http.MethodGet, path: "/api/v1/openapi.json", status: http.StatusOK},
		{method: http.MethodHead, path: "/api/v1/system/info", status: http.StatusMethodNotAllowed},
		{method: http.MethodGet, path: "/agent/v1/unknown", status: http.StatusNotFound},
		{method: http.MethodGet, path: "/mdm/v1/unknown", status: http.StatusNotFound},
		{method: http.MethodGet, path: "/ddm/v1", status: http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(tt.method, tt.path, nil)
			router.ServeHTTP(recorder, request)
			if recorder.Code != tt.status {
				t.Fatalf("status = %d, want %d; body=%q", recorder.Code, tt.status, recorder.Body.String())
			}
			if tt.status == http.StatusMethodNotAllowed && recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", recorder.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestSystemInfoReportsOnlyKnownBuildCommit(t *testing.T) {
	t.Parallel()

	const release = "2.4.1"
	commit := strings.Repeat("ab", 20)
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{name: "stamped", in: commit, want: commit},
		{name: "unset"},
		{name: "unknown", in: "unknown"},
		{name: "short", in: "abc1234"},
		{name: "zero", in: strings.Repeat("0", 40)},
		{name: "not a commit", in: "https://source.example.test/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router, err := httpapi.NewRouter(httpapi.RouterConfig{
				ReleaseVersion: release,
				BuildCommitSHA: tc.in,
				Ready:          readinessFunc(func(context.Context) error { return nil }),
			})
			if err != nil {
				t.Fatalf("NewRouter: %v", err)
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/system/info", nil))
			if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("GET system info status=%d cache=%q", recorder.Code, recorder.Header().Get("Cache-Control"))
			}
			var body map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode system info: %v", err)
			}
			if body["version"] != release {
				t.Errorf("version = %v, want %q", body["version"], release)
			}
			if got, present := body["commitSha"]; present != (tc.want != "") || (present && got != tc.want) {
				t.Errorf("commitSha = %v (present: %t), want %q (empty means omitted)", got, present, tc.want)
			}
		})
	}
}

// Passkey sign-in and bootstrap registration are gone from every composition,
// not only from the OIDC-only one the daemon serves.
func TestRouterMountsNoLocalCredentialCeremony(t *testing.T) {
	t.Parallel()

	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion:  "test-release",
		Ready:           readinessFunc(func(context.Context) error { return nil }),
		BrowserOrigin:   "https://control.example.test",
		BrowserSessions: auth.NewStore(new(pgxpool.Pool)),
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	var document struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	if document.Paths["/api/v1/session"] == nil {
		t.Fatal("OpenAPI lacks the browser session control route")
	}
	for _, path := range []string{
		"/api/v1/bootstrap/registration/options",
		"/api/v1/bootstrap/registration/verify",
		"/api/v1/authentication/options",
		"/api/v1/authentication/verify",
		"/api/v1/authentication/credentials/registration/options",
		"/api/v1/authentication/credentials/registration/verify",
		"/api/v1/authentication/recovery/request",
		"/api/v1/authentication/recovery/consume",
		"/api/v1/invitations",
		"/api/v1/invitations/acceptance/finish",
		"/api/v1/session/step-up/options",
		"/api/v1/session/step-up/verify",
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{}`)))
		if response.Code != http.StatusNotFound {
			t.Errorf("POST %s = %d, want not found", path, response.Code)
		}
		if document.Paths[path] != nil {
			t.Errorf("OpenAPI still describes %s", path)
		}
	}
}

func TestRouterObservesRegisteredTemplateWithoutConcreteRequestData(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
		ReleaseVersion:        "test-release",
		DeploymentEnvironment: obs.EnvironmentTest,
		RuntimeName:           obs.RuntimeGo,
	})
	if err != nil {
		t.Fatalf("NewGateway() error = %v", err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test-release",
		Ready:          readinessFunc(func(context.Context) error { return nil }),
		Observe:        gateway,
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/system/info?token=must-not-log", nil))
	if !bytes.Contains(output.Bytes(), []byte(`"http.route":"/api/v1/system/info"`)) {
		t.Fatalf("log lacks registered route template: %s", output.String())
	}
	if bytes.Contains(output.Bytes(), []byte("must-not-log")) || bytes.Contains(output.Bytes(), []byte("token")) {
		t.Fatalf("log contains concrete request data: %s", output.String())
	}
}

func TestReadinessFailureIsFixedAndRedacted(t *testing.T) {
	t.Parallel()

	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test-release",
		Ready:          readinessFunc(func(context.Context) error { return context.Canceled }),
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", recorder.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["status"] != "not-ready" || len(body) != 1 {
		t.Fatalf("body = %#v", body)
	}
}
