package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// #1550 AC2: a step-up check that refused only on the passkey window turns
// the route's own 401 or 403 into the one distinct step-up-required refusal;
// every other refusal, and every other status, is unchanged.
func TestStepUpBoundaryAnswersADistinctRefusalOnlyForAMarkedRequest(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name     string
		mark     bool
		failures FailureSet
		status   int
		code     string
	}{
		{name: "marked forbidden", mark: true, failures: FailureSet{Authorization: auth.ErrSessionUnavailable}, status: http.StatusForbidden, code: stepUpRequiredCode},
		{name: "marked unauthorized", mark: true, failures: FailureSet{Authentication: auth.ErrSessionUnavailable}, status: http.StatusForbidden, code: stepUpRequiredCode},
		{name: "unmarked forbidden", failures: FailureSet{Authorization: auth.ErrSessionUnavailable}, status: http.StatusForbidden, code: "forbidden"},
		{name: "unmarked unauthorized", failures: FailureSet{Authentication: auth.ErrSessionUnavailable}, status: http.StatusUnauthorized, code: "unauthorized"},
		{name: "marked conflict", mark: true, failures: FailureSet{State: errors.New("conflict")}, status: http.StatusConflict, code: "invalid-state"},
		// A service that folds the refusal into "unavailable" still reaches
		// the console as a step-up (Codex finding on #1635).
		{name: "marked unavailable", mark: true, failures: FailureSet{Dependency: errors.New("unavailable")}, status: http.StatusForbidden, code: stepUpRequiredCode},
		{name: "unmarked unavailable", failures: FailureSet{Dependency: errors.New("unavailable")}, status: http.StatusServiceUnavailable, code: "unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			router := chi.NewRouter()
			router.Use(stepUpBoundary(false))
			router.Post("/probe", func(writer http.ResponseWriter, request *http.Request) {
				if test.mark {
					auth.RecordStepUpRequired(request.Context())
				}
				writeFailure(writer, test.failures)
			})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/probe", nil))
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q: %v", response.Body.String(), err)
			}
			if response.Code != test.status || body["error"] != test.code {
				t.Fatalf("response = %d %v, want %d %s", response.Code, body, test.status, test.code)
			}
			if test.code == stepUpRequiredCode {
				if body["cause"] != stepUpRequiredCause || body["retryable"] != false || body["requestId"] == "" || response.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("step-up refusal = %v cache=%q", body, response.Header().Get("Cache-Control"))
				}
				if !strings.Contains(stepUpRequiredCause, "confirm with your passkey") {
					t.Fatal("passkey composition must keep its passkey confirmation guidance")
				}
				if len(stepUpRequiredCause) > 240 || strings.ContainsAny(stepUpRequiredCause, "\r\n") {
					t.Fatal("step-up cause must fit the console's displayed-detail bound")
				}
			}
		})
	}
}

// Routes that write their own JSON or raw bytes are covered too: the writer,
// not writeJSON, replaces the refusal.
func TestStepUpBoundaryReplacesARefusalWrittenOutsideWriteJSON(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	router.Use(stepUpBoundary(false))
	router.Post("/raw", func(writer http.ResponseWriter, request *http.Request) {
		auth.RecordStepUpRequired(request.Context())
		writer.Header().Set("Content-Type", "text/plain")
		writer.Header().Set("Content-Length", "11")
		writer.WriteHeader(http.StatusServiceUnavailable)
		_, _ = writer.Write([]byte("unavailable"))
	})
	router.Post("/no-store-json", func(writer http.ResponseWriter, request *http.Request) {
		auth.RecordStepUpRequired(request.Context())
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(writer).Encode(map[string]string{"error": "unavailable"})
	})
	router.Post("/accepted", func(writer http.ResponseWriter, request *http.Request) {
		auth.RecordStepUpRequired(request.Context())
		writer.WriteHeader(http.StatusAccepted)
		_, _ = writer.Write([]byte("{}"))
	})
	for _, path := range []string{"/raw", "/no-store-json"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusForbidden || body["error"] != stepUpRequiredCode || response.Header().Get("Content-Type") != "application/json" || response.Header().Get("Content-Length") != "" {
			t.Fatalf("%s = %d %q %v", path, response.Code, response.Body.String(), response.Header())
		}
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/accepted", nil))
	if response.Code != http.StatusAccepted || response.Body.String() != "{}" {
		t.Fatalf("a success after a mark = %d %q, want unchanged", response.Code, response.Body.String())
	}
}
