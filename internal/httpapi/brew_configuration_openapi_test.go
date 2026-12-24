package httpapi

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestBrewConfigurationOpenAPIUsesMountedProtocolContract(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addBrewConfigurationOpenAPI(document)

	paths := document["paths"].(map[string]any)
	for _, path := range []string{
		"/api/v1/brew-configuration",
		"/api/v1/brew-configuration/effective",
		"/agent/v1/brew-configuration/effective",
		"/agent/v1/brew-configuration/acknowledgements",
	} {
		if paths[path] == nil {
			t.Errorf("Brew configuration OpenAPI omits %s", path)
		}
	}

	securitySchemes, schemas := openAPIComponents(document)
	if !reflect.DeepEqual(securitySchemes["DeviceSessionBearer"], map[string]any{"type": "http", "scheme": "bearer"}) {
		t.Fatalf("device bearer security scheme = %#v", securitySchemes["DeviceSessionBearer"])
	}
	configuration := schemas["BrewConfigurationV1"].(map[string]any)
	if configuration["additionalProperties"] != false {
		t.Fatalf("Brew configuration schema is not closed: %#v", configuration)
	}
	settings := configuration["properties"].(map[string]any)["settings"].(map[string]any)
	if settings["maxItems"] != protocol.BrewConfigurationV2MaximumSettingRecords {
		t.Fatalf("Brew configuration maxItems = %#v, want %d", settings["maxItems"], protocol.BrewConfigurationV2MaximumSettingRecords)
	}
	if !strings.Contains(fmt.Sprint(settings["items"]), brewconfiguration.VerifyAttestationsSetting) {
		t.Fatalf("Brew configuration OpenAPI omits %s", brewconfiguration.VerifyAttestationsSetting)
	}
	v3 := schemas["BrewConfigurationV3"].(map[string]any)
	proxy := v3["properties"].(map[string]any)["proxy"].(map[string]any)
	if proxy["additionalProperties"] != false || proxy["minProperties"] != 1 || len(proxy["properties"].(map[string]any)) != 4 {
		t.Fatalf("expected closed proxy block: %#v", proxy)
	}
	for _, path := range []string{"/api/v1/brew-configuration", "/api/v1/brew-configuration/effective", "/agent/v1/brew-configuration/effective"} {
		for method, op := range paths[path].(map[string]any) {
			if !strings.Contains(fmt.Sprint(op), protocol.BrewConfigurationV3HashRevision) {
				t.Errorf("%s %s omits v3", method, path)
			}
		}
	}
	create := paths["/api/v1/brew-configuration"].(map[string]any)["post"].(map[string]any)
	if !strings.Contains(fmt.Sprint(create["requestBody"]), "https_proxy") {
		t.Error("authoring request omits proxy")
	}
	endpoint := schemas["BrewConfigurationEndpointStateV1"]
	if endpoint == nil || !strings.Contains(fmt.Sprint(endpoint), "attestations") {
		t.Fatalf("per-device state omits the attestations posture: %#v", endpoint)
	}
}
