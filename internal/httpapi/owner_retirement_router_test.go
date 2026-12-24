package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestRouterMountsAndDocumentsClosedOwnerRetirementRoute(t *testing.T) {
	t.Parallel()
	observer := &waveOneObserver{}
	config := OwnerRetirementRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{}, auth.ErrSessionUnavailable
		}),
		Service: ownerRetirementServiceFunc(func(context.Context, device.OwnerRetirementRequest) (device.OwnerRetirementReceipt, error) {
			return device.OwnerRetirementReceipt{}, device.ErrDeviceRetirementUnavailable
		}),
		ExpectedOrigin: "https://control.example.test",
		MaximumDevices: 50,
	}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion:  "test-release",
		Ready:           waveOneReadinessFunc(func(context.Context) error { return nil }),
		OwnerRetirement: &config,
		Observe:         observer,
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/device-retirements", nil))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("mounted retirement POST = %d, want 400", response.Code)
	}
	if len(observer.events) != 1 || observer.events[0].Route != obs.RouteOwnerDeviceRetirements {
		t.Fatalf("retirement telemetry = %#v", observer.events)
	}
	head := httptest.NewRecorder()
	router.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/api/v1/device-retirements", nil))
	if head.Code != http.StatusMethodNotAllowed {
		t.Fatalf("retirement HEAD = %d, want 405", head.Code)
	}
	openAPI := httptest.NewRecorder()
	router.ServeHTTP(openAPI, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	var document map[string]any
	if err := json.Unmarshal(openAPI.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	paths := document["paths"].(map[string]any)
	operation := paths["/api/v1/device-retirements"].(map[string]any)["post"].(map[string]any)
	requestSchema := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	deviceIDs := requestSchema["properties"].(map[string]any)["deviceIds"].(map[string]any)
	if deviceIDs["maxItems"] != float64(50) {
		t.Fatalf("retirement OpenAPI maximum = %#v", deviceIDs["maxItems"])
	}
}
