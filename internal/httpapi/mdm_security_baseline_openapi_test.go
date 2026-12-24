package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestSecurityBaselinePublishedOpenAPIAndRouterRegistration(t *testing.T) {
	t.Parallel()
	config := MDMDeviceRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: mdmDeviceFixtureService{result: declarativeFixtureDevice("11111111-1111-4111-8111-111111111111", nil)}, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{}, MDMDevices: &config})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body)
	}
	var document map[string]any
	if json.Unmarshal(response.Body.Bytes(), &document) != nil {
		t.Fatal("invalid published OpenAPI")
	}
	const path = "/api/v1/devices/{deviceId}/mdm/security-baseline"
	fixture, err := os.ReadFile("testdata/security-baseline/observed.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateLayerResponse(t, document, path, "get", "200", fixture); err != nil {
		t.Fatal("public response rejected by published schema", err)
	}
	reject := func(mutate func(map[string]any)) {
		t.Helper()
		var value map[string]any
		_ = json.Unmarshal(fixture, &value)
		mutate(value)
		raw, _ := json.Marshal(value)
		if validateLayerResponse(t, document, path, "get", "200", raw) == nil {
			t.Fatal("false resulting-state contract admitted")
		}
	}
	control := func(value map[string]any, index int) map[string]any {
		return value["channels"].([]any)[0].(map[string]any)["baseline"].(map[string]any)["controls"].([]any)[index].(map[string]any)
	}
	for _, index := range []int{0, 1, 4, 5, 7} {
		reject(func(value map[string]any) {
			control(value, index)["availability"] = "reported"
			control(value, index)["value"] = map[string]any{"enforced": true}
		})
	}
	reject(func(value map[string]any) {
		control(value, 3)["provenance"].(map[string]any)["reportId"] = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	})
	reject(func(value map[string]any) {
		control(value, 3)["value"].(map[string]any)["firewall"].(map[string]any)["BlockAllIncoming"] = nil
	})
	reject(func(value map[string]any) { control(value, 2)["availability"] = "unreported" })
	reject(func(value map[string]any) {
		task := control(value, 2)["value"].(map[string]any)["registrations"].([]any)[0].(map[string]any)
		task["launchd"].(map[string]any)["program-arguments"] = []string{"secret"}
	})
	response = httptest.NewRecorder()
	router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/devices/11111111-1111-4111-8111-111111111111/mdm/security-baseline"))
	if response.Code != 200 {
		t.Fatal("router registration unreachable", response.Code, response.Body)
	}
	// Composition absence never publishes or mounts a phantom read route.
	absent, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{}})
	if err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	absent.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/devices/11111111-1111-4111-8111-111111111111/mdm/security-baseline", nil))
	if response.Code != 404 {
		t.Fatal("unconfigured route mounted", response.Code)
	}
}
