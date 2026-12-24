package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
)

// mdmFileVaultLocatorService answers the enrolment read with the locator the
// deviceread service would derive, and records the runtime it was handed.
type mdmFileVaultLocatorService struct {
	mdmEnrolmentFixtureService
	runtimes []deviceread.EnrolmentRuntime
}

func (service *mdmFileVaultLocatorService) EnrolmentWithRuntime(_ context.Context, _ auth.Session, _ string, runtime deviceread.EnrolmentRuntime) (deviceread.EnrolmentDetail, error) {
	service.runtimes = append(service.runtimes, runtime)
	detail := mdmEnrolmentFixtureDetail()
	if runtime.FileVaultReveal {
		detail.FileVaultReveal = &deviceread.EnrolmentFileVaultReveal{DeviceChannelID: "synthetic-channel"}
	}
	return detail, nil
}

// The enrolment read hands the FileVault reveal runtime to the service exactly
// when the router composed the reveal routes, and the response names the
// locator only then.
func TestFileVaultRevealLocatorRuntimeFollowsComposedRoutes(t *testing.T) {
	t.Parallel()
	for _, mounted := range []bool{false, true} {
		service := &mdmFileVaultLocatorService{}
		config := RouterConfig{ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{}, MDMDevices: &MDMDeviceRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}}
		if mounted {
			config.MDMFileVaultReveal = &MDMFileVaultRevealRoutesConfig{Service: filevault.NewRevealService(nil, nil), ExpectedOrigin: ownerEnrollmentTestOrigin}
		}
		router, err := NewRouter(config)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111"))
		if response.Code != http.StatusOK {
			t.Fatalf("mounted=%v status=%d %s", mounted, response.Code, response.Body)
		}
		if len(service.runtimes) != 1 || service.runtimes[0].FileVaultReveal != mounted {
			t.Fatalf("mounted=%v runtimes=%+v", mounted, service.runtimes)
		}
		if named := strings.Contains(response.Body.String(), `"fileVaultReveal":{"deviceChannelId":"synthetic-channel"}`); named != mounted {
			t.Fatalf("mounted=%v body names the locator=%v", mounted, named)
		}
	}
}

// The locator is an optional, closed object in the published contract.
func TestFileVaultRevealLocatorOpenAPIIsOptionalAndClosed(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMEnrolmentReadOpenAPI(document, false)
	detail := document["components"].(map[string]any)["schemas"].(map[string]any)["MDMFleetEnrolmentDetail"].(map[string]any)
	if slices.Contains(detail["required"].([]string), "fileVaultReveal") {
		t.Fatal("fileVaultReveal must be optional")
	}
	locator, ok := detail["properties"].(map[string]any)["fileVaultReveal"].(map[string]any)
	if !ok || locator["type"] != "object" || locator["additionalProperties"] != false || !slices.Equal(locator["required"].([]string), []string{"deviceChannelId"}) {
		t.Fatalf("fileVaultReveal schema = %v", locator)
	}
	properties := locator["properties"].(map[string]any)
	approval, ok := properties["agentRevealApprovalAvailable"].(map[string]any)
	if len(properties) != 2 || !ok || approval["type"] != "boolean" {
		t.Fatalf("fileVaultReveal properties = %v, want a channel ID and optional boolean approval flag", properties)
	}
	channel := properties["deviceChannelId"].(map[string]any)
	if channel["type"] != "string" || channel["minLength"] != 1 || channel["maxLength"] != 255 {
		t.Fatalf("deviceChannelId schema = %v", channel)
	}
}
