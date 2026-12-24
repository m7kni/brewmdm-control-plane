package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

// The route is unauthenticated, so it names the service and its build and says
// nothing about how many nodes serve the deployment (#4336).
func TestSystemInfoDoesNotDescribeTheDeploymentTopology(t *testing.T) {
	t.Parallel()

	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test-release",
		Ready:          readinessFunc(func(context.Context) error { return nil }),
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/system/info", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for key := range body {
		if key != "service" && key != "version" {
			t.Errorf("system info carries %q; want only service and version without a stamped commit", key)
		}
	}
	if body["service"] != "brewmdm-control-plane" || body["version"] != "test-release" {
		t.Fatalf("body = %#v", body)
	}
}
