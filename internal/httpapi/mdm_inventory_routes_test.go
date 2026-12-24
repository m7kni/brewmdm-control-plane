package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMountMDMInventoryRoutesRejectsIncompleteDependencies(t *testing.T) {
	t.Parallel()
	if err := MountMDMInventoryRoutes(nil, MDMInventoryRoutesConfig{}); err == nil {
		t.Fatal("mounted inventory route without dependencies")
	}
}
func TestMDMInventoryRouteRejectsMalformedMutationBeforeAuthentication(t *testing.T) {
	t.Parallel()
	routes := mdmInventoryRoutes{config: MDMInventoryRoutesConfig{ExpectedOrigin: "https://console.example.test"}}
	request := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/mdm/inventory-queries?query=1", nil)
	response := httptest.NewRecorder()
	routes.enqueue(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
}
