package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

// A load balancer routes on the status alone, and the body never says which
// check failed (#4362).
func TestReadinessNeedsTheDatabaseAndAServingWritableNode(t *testing.T) {
	t.Parallel()
	ready := func(context.Context) error { return nil }
	for name, testCase := range map[string]struct {
		database, node func(context.Context) error
		status         int
		body           string
	}{
		"single process without a node check": {ready, nil, http.StatusOK, `{"status":"ready"}`},
		"serving node":                        {ready, ready, http.StatusOK, `{"status":"ready"}`},
		"database does not answer":            {func(context.Context) error { return errors.New("connection refused") }, ready, http.StatusServiceUnavailable, `{"status":"not-ready"}`},
		"node is starting or draining":        {ready, func(context.Context) error { return nodes.ErrNotServing }, http.StatusServiceUnavailable, `{"status":"not-ready"}`},
		"session is read-only":                {ready, func(context.Context) error { return nodes.ErrReadOnly }, http.StatusServiceUnavailable, `{"status":"not-ready"}`},
	} {
		config := httpapi.RouterConfig{ReleaseVersion: "test-release", Ready: readinessFunc(testCase.database)}
		if testCase.node != nil {
			config.NodeReady = readinessFunc(testCase.node)
		}
		router, err := httpapi.NewRouter(config)
		if err != nil {
			t.Fatalf("%s: NewRouter() error = %v", name, err)
		}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if recorder.Code != testCase.status || strings.TrimSpace(recorder.Body.String()) != testCase.body {
			t.Errorf("%s: /readyz = %d %s, want %d %s", name, recorder.Code, recorder.Body.String(), testCase.status, testCase.body)
		}
		// Liveness is the process alone: a node that is not ready is still alive.
		recorder = httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != `{"status":"ok"}` {
			t.Errorf("%s: /healthz = %d %s, want 200 ok", name, recorder.Code, recorder.Body.String())
		}
	}
}

func TestReadinessDoesNotAskTheNodeWhenTheDatabaseDoesNotAnswer(t *testing.T) {
	t.Parallel()
	asked := false
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test-release",
		Ready:          readinessFunc(func(context.Context) error { return errors.New("connection refused") }),
		NodeReady:      readinessFunc(func(context.Context) error { asked = true; return nil }),
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recorder.Code != http.StatusServiceUnavailable || asked {
		t.Fatalf("/readyz = %d, node asked = %v; want 503 without a node read", recorder.Code, asked)
	}
}
