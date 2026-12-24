package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestWaveTwoRoutesOpenAPIAndTelemetryUseOnlyClosedTemplates(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatalf("LimitsV1() error = %v", err)
	}
	agent := AgentWaveTwoRoutesConfig{
		Authority: waveTwoAgentAuthorityStub{},
		Inventory: waveTwoInventoryStub{accept: func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentInventoryHTTPResult, error) {
			return AgentInventoryHTTPResult{}, inventory.ErrUnavailable
		}},
		Policy: unavailableWaveTwoPolicy(),
		Compliance: waveTwoComplianceStub{accept: func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentComplianceHTTPResult, error) {
			return AgentComplianceHTTPResult{}, compliance.ErrUnavailable
		}},
	}
	ownerTest := ownerWaveTwoRouteConfigForTest(ownerWaveTwoSessionsStub{}.session)
	owner := ownerTest.Config()
	owner.CursorUTF8Bytes = limits.CursorUTF8Bytes
	owner.ResponseBytes = limits.ResponseBytes
	observer := &waveOneObserver{}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test-release", Ready: waveOneReadinessFunc(func(context.Context) error { return nil }),
		AgentWaveTwo: &agent, OwnerWaveTwo: &owner, Observe: observer,
		PolicyAcknowledgements: &PolicyAcknowledgementRoutesConfig{Authority: agent.Authority, Service: &policyAckService{}},
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	var document struct {
		Paths map[string]map[string]struct {
			Responses map[string]json.RawMessage `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	want := map[string]string{
		"/agent/v1/inventory/homebrew/snapshots":         "post",
		"/agent/v1/policy/trust-bootstrap":               "post",
		"/agent/v1/policy/effective":                     "get",
		"/agent/v1/policy/homebrew/containment-reports":  "post",
		"/api/v1/devices":                                "get",
		"/api/v1/devices/{deviceId}":                     "get",
		"/api/v1/devices/{deviceId}/inventory/homebrew":  "get",
		"/api/v1/devices/{deviceId}/compliance/homebrew": "get",
		"/api/v1/policy":                                 "get",
		"/api/v1/policy/activate":                        "post",
	}
	for path, method := range want {
		operations, ok := document.Paths[path]
		if !ok || len(operations[method].Responses) == 0 || len(operations["head"].Responses) != 1 {
			t.Fatalf("OpenAPI operation %s %s = %#v", method, path, operations)
		}
	}

	var contract map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &contract); err != nil {
		t.Fatalf("decode OpenAPI contract: %v", err)
	}
	paths := contract["paths"].(map[string]any)
	operation := func(path, method string) map[string]any {
		return paths[path].(map[string]any)[method].(map[string]any)
	}
	refAt := func(value map[string]any, keys ...string) string {
		current := any(value)
		for _, key := range keys {
			current = current.(map[string]any)[key]
		}
		return current.(string)
	}
	if got := refAt(operation("/agent/v1/inventory/homebrew/snapshots", "post"), "requestBody", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/HomebrewInventorySnapshotV2" {
		t.Fatalf("inventory request schema ref = %q", got)
	}
	if got := refAt(operation("/agent/v1/policy/trust-bootstrap", "post"), "responses", "200", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/PolicyTrustBootstrapV2" {
		t.Fatalf("bootstrap response schema ref = %q", got)
	}
	effective := operation("/agent/v1/policy/effective", "get")
	if got := refAt(effective, "responses", "200", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/EffectivePolicyBundleV2" {
		t.Fatalf("effective response schema ref = %q", got)
	}
	const deliveryHeader = "BrewMDM-Policy-Delivery-ID"
	for status, response := range effective["responses"].(map[string]any) {
		headers, _ := response.(map[string]any)["headers"].(map[string]any)
		if (headers[deliveryHeader] != nil) != (status == "200") {
			t.Errorf("effective policy %s has incorrect delivery header presence", status)
		}
	}
	acknowledgement := operation("/agent/v1/policy/application-acknowledgements", "post")
	if got := refAt(acknowledgement, "requestBody", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/PolicyApplicationAcknowledgementV1" {
		t.Fatalf("acknowledgement request schema ref = %q", got)
	}
	parameters, _ := acknowledgement["parameters"].([]any)
	if len(parameters) != 1 {
		t.Fatal("acknowledgement did not publish a singleton optional delivery header")
	}
	parameter := parameters[0].(map[string]any)
	if parameter["name"] != deliveryHeader || parameter["in"] != "header" || parameter["required"] != false {
		t.Fatal("acknowledgement delivery field is not an optional header")
	}
	if got := refAt(operation("/agent/v1/policy/homebrew/containment-reports", "post"), "requestBody", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/HomebrewContainmentReportV1" {
		t.Fatalf("containment request schema ref = %q", got)
	}
	containmentReceipt := operation("/agent/v1/policy/homebrew/containment-reports", "post")["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)["receipt"].(map[string]any)
	if !reflect.DeepEqual(containmentReceipt["required"], []any{"executionId", "acceptedAt", "complianceStatus", "outcome"}) {
		t.Fatalf("containment receipt required = %#v", containmentReceipt["required"])
	}
	if got := containmentReceipt["properties"].(map[string]any)["outcome"].(map[string]any)["enum"].([]any); !reflect.DeepEqual(got, []any{"policy-unavailable-or-corrupt", "target-denied", "prediction-unavailable-or-ambiguous", "predicted-member-denied", "pre-state-changed", "executed-contained", "executed-with-admitted-divergence", "execution-failed-contained", "containment-breach", "containment-unknown"}) {
		t.Fatalf("containment receipt outcome enum = %#v", got)
	}
	if got := refAt(operation("/api/v1/devices/{deviceId}/compliance/homebrew", "get"), "responses", "200", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/WaveTwoCompliance" {
		t.Fatalf("compliance response schema ref = %q", got)
	}
	if got := refAt(operation("/api/v1/devices", "get"), "responses", "200", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/WaveTwoDevicePage" {
		t.Fatalf("device list response schema ref = %q", got)
	}
	if got := refAt(operation("/api/v1/devices/{deviceId}", "get"), "responses", "200", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/WaveTwoDevice" {
		t.Fatalf("device detail response schema ref = %q", got)
	}
	activation := operation("/api/v1/policy/activate", "post")
	if got := refAt(activation, "requestBody", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/WaveTwoPolicyActivationRequest" {
		t.Fatalf("activation request schema ref = %q", got)
	}
	if got := refAt(activation, "responses", "200", "content", "application/json", "schema", "$ref"); got != "#/components/schemas/WaveTwoPolicyActivationResponse" {
		t.Fatalf("activation response schema ref = %q", got)
	}
	components := contract["components"].(map[string]any)
	if len(components["securitySchemes"].(map[string]any)) != 2 {
		t.Fatalf("Wave 2 OpenAPI components = %#v", components)
	}
	schemas := components["schemas"].(map[string]any)
	for _, name := range []string{"HomebrewInventorySnapshotV2", "PolicyTrustBootstrapV2", "EffectivePolicyBundleV2", "HomebrewContainmentReportV1", "WaveTwoDevice", "WaveTwoInventoryPage", "WaveTwoInventoryCatalogueMetadataEntry", "WaveTwoCompliance", "WaveTwoPolicyActivationRequest"} {
		if _, ok := schemas[name]; !ok {
			t.Fatalf("Wave 2 OpenAPI missing schema %q", name)
		}
	}
	inventorySnapshot := schemas["HomebrewInventorySnapshotV2"].(map[string]any)
	if !reflect.DeepEqual(inventorySnapshot["required"], []any{"collectedAt", "agentVersion", "endpointUpdateVariant", "sourceVersions", "content", "contentHash"}) ||
		!reflect.DeepEqual(inventorySnapshot["properties"].(map[string]any)["endpointUpdateVariant"].(map[string]any)["enum"], []any{"test", "production"}) {
		t.Fatalf("inventory endpoint update variant schema = %#v", inventorySnapshot)
	}
	inventoryPage := schemas["WaveTwoInventoryPage"].(map[string]any)
	if !reflect.DeepEqual(inventoryPage["required"], []any{"deviceId", "collectedAt", "acceptedAt", "catalogueMetadata", "catalogueMetadataComplete", "items", "itemsComplete", "nextCursor"}) {
		t.Fatalf("inventory page required = %#v", inventoryPage["required"])
	}
	metadata := schemas["WaveTwoInventoryCatalogueMetadataEntry"].(map[string]any)
	if metadata["additionalProperties"] != false || !reflect.DeepEqual(metadata["required"], []any{"kind", "identity", "displayName", "description", "homepage", "availableVersion", "availability"}) {
		t.Fatalf("catalogue metadata schema = %#v", metadata)
	}
	metadataProperties := metadata["properties"].(map[string]any)
	if !reflect.DeepEqual(metadataProperties["kind"].(map[string]any)["enum"], []any{"formula", "cask"}) || metadataProperties["identity"].(map[string]any)["type"] != "string" || metadataProperties["displayName"].(map[string]any)["type"] != "string" {
		t.Fatalf("catalogue metadata core properties = %#v", metadataProperties)
	}
	for _, name := range []string{"description", "homepage", "availableVersion"} {
		if !reflect.DeepEqual(metadataProperties[name].(map[string]any)["type"], []any{"string", "null"}) {
			t.Fatalf("catalogue metadata %s schema = %#v", name, metadataProperties[name])
		}
	}
	availability := metadataProperties["availability"].(map[string]any)
	if availability["additionalProperties"] != false || !reflect.DeepEqual(availability["required"], []any{"platform", "architecture", "status", "bottleTag"}) {
		t.Fatalf("catalogue availability schema = %#v", availability)
	}
	availabilityProperties := availability["properties"].(map[string]any)
	if !reflect.DeepEqual(availabilityProperties["platform"].(map[string]any)["enum"], []any{"macos", "linux"}) ||
		!reflect.DeepEqual(availabilityProperties["architecture"].(map[string]any)["enum"], []any{"arm64", "x86_64"}) ||
		!reflect.DeepEqual(availabilityProperties["status"].(map[string]any)["enum"], []any{"bottle", "no-bottle", "hard-refused"}) ||
		!reflect.DeepEqual(availabilityProperties["bottleTag"].(map[string]any)["type"], []any{"string", "null"}) {
		t.Fatalf("catalogue availability properties = %#v", availabilityProperties)
	}
	deviceSchema := schemas["WaveTwoDevice"].(map[string]any)
	deviceProperties := deviceSchema["properties"].(map[string]any)
	if _, ok := deviceProperties["scriptReadiness"]; !ok {
		t.Fatal("device detail does not document script readiness")
	}
	listSchema := schemas["WaveTwoDevicePage"].(map[string]any)
	listItem := listSchema["properties"].(map[string]any)["items"].(map[string]any)["items"].(map[string]any)
	if ref, ok := listItem["$ref"].(string); ok {
		listItem = schemas[strings.TrimPrefix(ref, "#/components/schemas/")].(map[string]any)
	}
	if _, ok := listItem["properties"].(map[string]any)["scriptReadiness"]; ok {
		t.Fatal("fleet list documents detail-only script readiness")
	}
	if !reflect.DeepEqual(deviceSchema["required"], []any{"id", "name", "placement", "platform", "authorityStatus", "liveness", "lastSeenAt", "createdAt", "revokedAt", "retiredAt", "retiredByOwnerUserId", "enrollmentApprovalSource", "approvingOwnerUserId", "sourceVersions", "endpointUpdateVariant", "facts", "ddmFacts", "runtimeSurfaceStatus"}) {
		t.Fatalf("device required properties = %#v", deviceSchema["required"])
	}
	if !reflect.DeepEqual(deviceProperties["enrollmentApprovalSource"].(map[string]any)["enum"], []any{"interactive", "preauthorized"}) ||
		!reflect.DeepEqual(deviceProperties["approvingOwnerUserId"].(map[string]any)["type"], []any{"string", "null"}) {
		t.Fatalf("device approval-source schema = %#v", deviceProperties)
	}
	if !reflect.DeepEqual(deviceProperties["platform"].(map[string]any)["enum"], []any{"macos", "linux"}) {
		t.Fatalf("device platform schema = %#v", deviceProperties["platform"])
	}
	if !reflect.DeepEqual(deviceProperties["endpointUpdateVariant"].(map[string]any)["enum"], []any{"test", "production"}) {
		t.Fatalf("device endpointUpdateVariant schema = %#v", deviceProperties["endpointUpdateVariant"])
	}
	sourceVersionsProperty, ok := deviceProperties["sourceVersions"].(map[string]any)
	if !ok {
		t.Fatalf("device sourceVersions schema = %#v", deviceProperties["sourceVersions"])
	}
	sourceVersionsAlternatives, ok := sourceVersionsProperty["oneOf"].([]any)
	if !ok || len(sourceVersionsAlternatives) != 2 {
		t.Fatalf("device sourceVersions alternatives = %#v", sourceVersionsProperty)
	}
	sourceVersions := sourceVersionsAlternatives[0].(map[string]any)
	if sourceVersions["additionalProperties"] != false || !reflect.DeepEqual(sourceVersions["required"], []any{"agentVersion", "homebrewVersion", "workbrewVersion"}) || !reflect.DeepEqual(sourceVersionsAlternatives[1], map[string]any{"type": "null"}) {
		t.Fatalf("device sourceVersions closed schema = %#v", sourceVersionsProperty)
	}
	sourceVersionProperties := sourceVersions["properties"].(map[string]any)
	if sourceVersionProperties["agentVersion"].(map[string]any)["type"] != "string" || sourceVersionProperties["homebrewVersion"].(map[string]any)["type"] != "string" || !reflect.DeepEqual(sourceVersionProperties["workbrewVersion"].(map[string]any)["type"], []any{"string", "null"}) {
		t.Fatalf("device sourceVersions properties = %#v", sourceVersionProperties)
	}
	if !reflect.DeepEqual(deviceProperties["updateRing"].(map[string]any)["enum"], []any{"canary", "early", "broad"}) {
		t.Fatalf("device updateRing schema = %#v", deviceProperties["updateRing"])
	}
	runtimeSurfaceStatusProperty := deviceProperties["runtimeSurfaceStatus"].(map[string]any)
	runtimeSurfaceStatusAlternatives, ok := runtimeSurfaceStatusProperty["oneOf"].([]any)
	if !ok || len(runtimeSurfaceStatusAlternatives) != 2 || !reflect.DeepEqual(runtimeSurfaceStatusAlternatives[1], map[string]any{"type": "null"}) {
		t.Fatalf("device runtimeSurfaceStatus alternatives = %#v", runtimeSurfaceStatusProperty)
	}
	runtimeSurfaceStatus := runtimeSurfaceStatusAlternatives[0].(map[string]any)
	if runtimeSurfaceStatus["additionalProperties"] != false || !reflect.DeepEqual(runtimeSurfaceStatus["required"], []any{"state", "reportedAt", "updatedAt"}) {
		t.Fatalf("device runtimeSurfaceStatus closed schema = %#v", runtimeSurfaceStatus)
	}
	runtimeSurfaceStatusProperties := runtimeSurfaceStatus["properties"].(map[string]any)
	if !reflect.DeepEqual(runtimeSurfaceStatusProperties["state"].(map[string]any)["enum"], []any{"startup-retrying", "surfaces-ready"}) || runtimeSurfaceStatusProperties["reportedAt"].(map[string]any)["format"] != "date-time" || runtimeSurfaceStatusProperties["updatedAt"].(map[string]any)["format"] != "date-time" {
		t.Fatalf("device runtimeSurfaceStatus properties = %#v", runtimeSurfaceStatusProperties)
	}
	deviceListParameterNames := map[string]bool{}
	for _, raw := range operation("/api/v1/devices", "get")["parameters"].([]any) {
		deviceListParameterNames[raw.(map[string]any)["name"].(string)] = true
	}
	for _, name := range []string{"search", "status", "placement", "ring", "sort", "direction", "cursor"} {
		if !deviceListParameterNames[name] {
			t.Fatalf("device list OpenAPI missing parameter %q", name)
		}
	}
	parameterNames := map[string]bool{}
	for _, raw := range operation("/api/v1/devices/{deviceId}/inventory/homebrew", "get")["parameters"].([]any) {
		parameterNames[raw.(map[string]any)["name"].(string)] = true
	}
	for _, name := range []string{"X-CSRF-Token", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Origin", "deviceId", "search", "kind", "outdated", "sort", "direction", "cursor"} {
		if !parameterNames[name] {
			t.Fatalf("inventory Owner OpenAPI missing parameter %q", name)
		}
	}

	dynamic := "/api/v1/devices/123e4567-e89b-42d3-a456-426614174099"
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, dynamic, nil))
	last := observer.events[len(observer.events)-1]
	if last.Route != obs.RouteOwnerDevice || last.Route == obs.Route(dynamic) {
		t.Fatalf("telemetry route = %q, want closed template", last.Route)
	}
}

type waveTwoAgentAuthorityStub struct{}

func (waveTwoAgentAuthorityStub) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "123e4567-e89b-42d3-a456-426614174000", nil
}
