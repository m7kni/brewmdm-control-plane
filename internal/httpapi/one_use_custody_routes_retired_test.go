package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestOneUseCustodyRoutesAreRetired: a one-device token is redeemed on the
// claim route (#4331), so no router serves the signed prepare, reconcile or
// Owner repair route (#259).
func TestOneUseCustodyRoutesAreRetired(t *testing.T) {
	t.Parallel()
	router := composeFullManifestRouter(t, fullManifestRouterConfig(t))
	walked := walkManifestRouter(t, router)
	if !walked["POST /agent/v1/enrollment/claims"] || !walked["POST /api/v1/device-enrollment/preauthorizations/{authorizationId}/revoke"] {
		t.Fatal("the walked router lacks the enrolment routes that stay")
	}
	for _, route := range []string{
		"/agent/v1/enrollment/preauthorized/prepare",
		"/agent/v1/enrollment/preauthorized/reconcile",
		"/api/v1/device-enrollment/preauthorizations/{authorizationId}/repair",
	} {
		if walked["POST "+route] {
			t.Errorf("retired one-use custody route is still mounted: POST %s", route)
		}
	}
	for _, route := range []string{"/agent/v1/enrollment/preauthorized/prepare", "/agent/v1/enrollment/preauthorized/reconcile"} {
		request := httptest.NewRequest(http.MethodPost, route, http.NoBody)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("POST %s = %d, want 404", route, response.Code)
		}
	}
}
