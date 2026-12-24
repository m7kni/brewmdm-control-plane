package httpapi

import (
	"reflect"
	"sort"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func sortedKeys(values map[string]any) []string {
	result := make([]string, 0, len(values))
	for key := range values {
		result = append(result, key)
	}
	sort.Strings(result)
	return result
}

func TestWaveSevenAgentOpenAPIIsClosedAndAuthenticated(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addAgentEndpointUpdateOpenAPI(document)
	paths := document["paths"].(map[string]any)
	operations, ok := paths["/agent/v1/endpoint-update/resolve"].(map[string]any)
	if !ok {
		t.Fatal("Wave 7 OpenAPI omits endpoint update resolve")
	}
	if paths["/agent/v1/endpoint-update/outcomes"] == nil {
		t.Fatal("Wave 7 OpenAPI omits endpoint update outcomes")
	}
	if paths["/agent/v1/endpoint-update/stages"] == nil {
		t.Fatal("Wave 7 OpenAPI omits endpoint update stages")
	}
	operation := operations["get"].(map[string]any)
	security := operation["security"].([]map[string]any)
	if len(security) != 1 || security[0]["DeviceSessionBearer"] == nil {
		t.Fatalf("resolve security = %#v", security)
	}
	responses := operation["responses"].(map[string]any)
	for _, status := range []string{"200", "400", "401", "409", "503"} {
		if responses[status] == nil {
			t.Fatalf("resolve OpenAPI omits %s", status)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"EndpointUpdateManifestV1", "RollbackDirectiveV1", "AgentEndpointUpdateAssignmentV1", "AgentEndpointUpdateRollbackAssignmentV1", "AgentEndpointUpdateResolutionV1", "AgentEndpointUpdateStageV1", "AgentEndpointUpdateOutcomeV1"} {
		schema, ok := schemas[name].(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Fatalf("Wave 7 schema %s is not closed: %#v", name, schema)
		}
	}
	resolution := schemas["AgentEndpointUpdateResolutionV1"].(map[string]any)
	if properties := resolution["properties"].(map[string]any); !reflect.DeepEqual(sortedKeys(properties), []string{"assignment", "pollAfterSeconds", "rollbackAssignment"}) {
		t.Fatalf("resolution properties = %#v", properties)
	}
	outcome := schemas["AgentEndpointUpdateOutcomeV1"].(map[string]any)
	if properties := outcome["properties"].(map[string]any); !reflect.DeepEqual(sortedKeys(properties), []string{"manifestId", "outcome"}) {
		t.Fatalf("outcome properties = %#v", properties)
	}
}

func TestWaveSevenOwnerOpenAPIUsesClosedMutationContracts(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addOwnerEndpointUpdateOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{
		"/api/v1/devices/{deviceId}/update-ring",
		"/api/v1/endpoint-update/releases",
		"/api/v1/endpoint-update/releases/{releaseId}",
		"/api/v1/endpoint-update/rollback-directives",
		"/api/v1/endpoint-update/releases/{releaseId}/promote",
		"/api/v1/endpoint-update/releases/{releaseId}/halt",
	} {
		if paths[path] == nil {
			t.Fatalf("Wave 7 Owner OpenAPI omits %s", path)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"EndpointUpdateManifestV1", "RollbackDirectiveV1", "OwnerEndpointUpdateRingAssignmentV1", "OwnerEndpointUpdateRingManifestsV1", "OwnerEndpointUpdateReleaseCreateV1", "OwnerEndpointUpdateRingStatesV1", "OwnerEndpointUpdateReleaseV1", "OwnerEndpointUpdateReleaseEnvelopeV1", "OwnerEndpointUpdateReleaseSummaryV1", "OwnerEndpointUpdateReleasePageV1", "OwnerEndpointUpdateReleaseDetailV1", "OwnerEndpointUpdateReleaseDetailEnvelopeV1"} {
		schema, ok := schemas[name].(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Fatalf("Wave 7 Owner schema %s is not closed: %#v", name, schema)
		}
	}
	for _, name := range []string{"OwnerEndpointUpdateReleaseCreateV1", "OwnerEndpointUpdateReleaseV1", "OwnerEndpointUpdateReleaseSummaryV1", "OwnerEndpointUpdateReleaseDetailV1"} {
		schema := schemas[name].(map[string]any)
		properties := schema["properties"].(map[string]any)
		if !reflect.DeepEqual(properties["endpointUpdateVariant"].(map[string]any)["enum"], []string{"test", "production"}) {
			t.Fatalf("%s endpoint update variant schema = %#v", name, properties["endpointUpdateVariant"])
		}
	}
	assignRing := paths["/api/v1/devices/{deviceId}/update-ring"].(map[string]any)["put"].(map[string]any)
	wantRing := []map[string]any{{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}
	if parameters := assignRing["parameters"].([]map[string]any); !reflect.DeepEqual(parameters, append(wantRing, wantBrowserWriteHeaders()...)) {
		t.Fatalf("update-ring OpenAPI parameters = %#v", parameters)
	}
	for name, operation := range map[string]map[string]any{
		"update-ring":    assignRing,
		"release-list":   paths["/api/v1/endpoint-update/releases"].(map[string]any)["get"].(map[string]any),
		"release-detail": paths["/api/v1/endpoint-update/releases/{releaseId}"].(map[string]any)["get"].(map[string]any),
	} {
		responses := operation["responses"].(map[string]any)
		for status, code := range map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"} {
			if got := openAPIErrorCode(t, responses, status); got != code {
				t.Errorf("%s OpenAPI %s error = %q, want %q", name, status, got, code)
			}
		}
	}
	if got := openAPIErrorCode(t, assignRing["responses"].(map[string]any), "404"); got != "not-found" {
		t.Errorf("update-ring OpenAPI 404 error = %q, want not-found", got)
	}
	if got := openAPIErrorCode(t, paths["/api/v1/endpoint-update/releases/{releaseId}"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any), "404"); got != "not-found" {
		t.Errorf("release detail OpenAPI 404 error = %q, want not-found", got)
	}
}

func openAPIErrorCode(t *testing.T, responses map[string]any, status string) string {
	t.Helper()
	response, ok := responses[status].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI omits %s response: %#v", status, responses)
	}
	content, ok := response["content"].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI %s response lacks JSON content: %#v", status, response)
	}
	return content["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)["error"].(map[string]any)["const"].(string)
}

func TestWaveSevenRoutesHaveClosedTelemetryTemplates(t *testing.T) {
	t.Parallel()
	for _, want := range []obs.Route{
		obs.RouteAgentEndpointUpdateResolve,
		obs.RouteAgentEndpointUpdateStages,
		obs.RouteAgentEndpointUpdateOutcomes,
		obs.RouteOwnerDeviceUpdateRing,
		obs.RouteOwnerEndpointUpdateReleases,
		obs.RouteOwnerEndpointUpdateRelease,
		obs.RouteOwnerEndpointUpdateRollbacks,
		obs.RouteOwnerEndpointUpdatePromote,
		obs.RouteOwnerEndpointUpdateHalt,
		obs.RouteOwnerEndpointUpdatePackage,
		obs.RouteAgentEndpointUpdatePackage,
	} {
		if got, ok := observedRoute(string(want)); !ok || got != want {
			t.Fatalf("observedRoute(%q) = %q, %v", want, got, ok)
		}
	}
	for _, dynamic := range []string{
		"/api/v1/devices/33333333-3333-4333-8333-333333333333/update-ring",
		"/api/v1/endpoint-update/releases/44444444-4444-4444-8444-444444444444/promote",
		"/api/v1/endpoint-update/packages/55555555-5555-4555-8555-555555555555",
		"/agent/v1/endpoint-update/packages/55555555-5555-4555-8555-555555555555",
	} {
		if got, ok := observedRoute(dynamic); ok {
			t.Fatalf("observedRoute(%q) = %q, want rejected dynamic path", dynamic, got)
		}
	}
}

func TestWaveSevenEndpointUpdatePackageOpenAPIIsExact(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addEndpointUpdatePackageOpenAPI(document)
	paths := document["paths"].(map[string]any)

	ownerPath := paths["/api/v1/endpoint-update/packages/{manifestId}"].(map[string]any)
	owner, ok := ownerPath["put"].(map[string]any)
	if !ok || ownerPath["get"] != nil {
		t.Fatalf("owner package operation = %#v", ownerPath)
	}
	if security := owner["security"].([]map[string]any); !reflect.DeepEqual(security, []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}) {
		t.Fatalf("owner package security = %#v", security)
	}
	wantBinaryRequest := map[string]any{
		"required": true,
		"content":  map[string]any{"application/octet-stream": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}},
	}
	if request := owner["requestBody"].(map[string]any); !reflect.DeepEqual(request, wantBinaryRequest) {
		t.Fatalf("owner package request = %#v", request)
	}
	for status, code := range map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"} {
		if got := openAPIErrorCode(t, owner["responses"].(map[string]any), status); got != code {
			t.Errorf("owner package OpenAPI %s error = %q, want %q", status, got, code)
		}
	}

	agentPath := paths["/agent/v1/endpoint-update/packages/{manifestId}"].(map[string]any)
	agent, ok := agentPath["get"].(map[string]any)
	if !ok || agentPath["put"] != nil {
		t.Fatalf("agent package operation = %#v", agentPath)
	}
	if security := agent["security"].([]map[string]any); !reflect.DeepEqual(security, []map[string]any{{"DeviceSessionBearer": []string{}}}) {
		t.Fatalf("agent package security = %#v", security)
	}
	for status, code := range map[string]string{"400": "invalid-request", "401": "unauthorized", "409": "endpoint-update-conflict", "503": "unavailable"} {
		if got := openAPIErrorCode(t, agent["responses"].(map[string]any), status); got != code {
			t.Errorf("agent package OpenAPI %s error = %q, want %q", status, got, code)
		}
	}
	response := agent["responses"].(map[string]any)["200"].(map[string]any)
	if content := response["content"].(map[string]any); !reflect.DeepEqual(content, map[string]any{"application/octet-stream": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}) {
		t.Fatalf("agent package success content = %#v", content)
	}
	parameters := agent["parameters"].([]map[string]any)
	wantParameters := []map[string]any{{"name": "manifestId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}
	if !reflect.DeepEqual(parameters, wantParameters) || !reflect.DeepEqual(owner["parameters"].([]map[string]any), append(wantParameters, wantBrowserWriteHeaders()...)) {
		t.Fatalf("package parameters owner=%#v agent=%#v", owner["parameters"], parameters)
	}
}

func wantBrowserWriteHeaders() []map[string]any {
	return []map[string]any{
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie."},
		{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Must match the configured origin."},
	}
}
