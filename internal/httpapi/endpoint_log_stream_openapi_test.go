package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	endpointlogcontract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

type endpointLogStreamOpenAPIReadiness struct{}

func (endpointLogStreamOpenAPIReadiness) Ready(context.Context) error { return nil }

func TestEndpointLogStreamOpenAPIIsMountedAndContractConformant(t *testing.T) {
	t.Parallel()
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test-release",
		Ready:          endpointLogStreamOpenAPIReadiness{},
		AgentEndpointLogStream: &AgentEndpointLogStreamRoutesConfig{
			Authority: logAuthority{},
			Service:   &logService{},
		},
		OwnerEndpointLogStream: &OwnerEndpointLogStreamRoutesConfig{
			Sessions:       ownerLogSessions{},
			Service:        &ownerLogService{},
			ExpectedOrigin: "https://example.test",
		},
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI status = %d, body = %s", response.Code, response.Body.String())
	}
	var document struct {
		Paths      map[string]map[string]map[string]any `json:"paths"`
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}

	operations := map[string]map[string]map[string]any{
		"/agent/v1/endpoint-log-stream/configuration":            document.Paths["/agent/v1/endpoint-log-stream/configuration"],
		"/agent/v1/endpoint-log-stream/batches":                  document.Paths["/agent/v1/endpoint-log-stream/batches"],
		"/api/v1/devices/{deviceId}/endpoint-log-stream":         document.Paths["/api/v1/devices/{deviceId}/endpoint-log-stream"],
		"/api/v1/devices/{deviceId}/endpoint-log-stream/records": document.Paths["/api/v1/devices/{deviceId}/endpoint-log-stream/records"],
	}
	for path, methods := range operations {
		if methods == nil {
			t.Fatalf("OpenAPI omits mounted endpoint-log path %q", path)
		}
		wantMethods := 1
		if path == "/api/v1/devices/{deviceId}/endpoint-log-stream" {
			wantMethods = 2
		}
		if len(methods) != wantMethods {
			t.Fatalf("OpenAPI endpoint-log path %q methods = %#v, want one mounted method", path, methods)
		}
	}

	configuration := operations["/agent/v1/endpoint-log-stream/configuration"]["get"]
	assertEndpointLogSecurity(t, configuration, "DeviceSessionBearer")
	assertEndpointLogResponses(t, configuration, "200", "400", "401", "405", "503")
	assertEndpointLogResponseSchemaRef(t, configuration, "200", "EndpointLogStreamConfigurationV1")

	batches := operations["/agent/v1/endpoint-log-stream/batches"]["post"]
	assertEndpointLogSecurity(t, batches, "DeviceSessionBearer")
	assertEndpointLogParameter(t, batches, "Content-Type", "header", true)
	assertEndpointLogParameter(t, batches, "Content-Encoding", "header", true)
	assertEndpointLogResponseSchemaRef(t, batches, "200", "EndpointLogBatchReceiptV1")
	requestSchema := endpointLogRequestSchema(t, batches)
	if requestSchema["$ref"] != "#/components/schemas/EndpointLogBatchV1" {
		t.Fatalf("batch request schema = %#v", requestSchema)
	}
	assertEndpointLogResponses(t, batches, "200", "400", "401", "405", "503")

	configure := operations["/api/v1/devices/{deviceId}/endpoint-log-stream"]["put"]
	assertEndpointLogSecurity(t, configure, "BrowserSessionCookie", "BrowserCSRFCookie")
	for _, name := range []string{"deviceId", "X-CSRF-Token", "Content-Type", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
		in := "header"
		if name == "deviceId" {
			in = "path"
		}
		assertEndpointLogParameter(t, configure, name, in, true)
	}
	configureBody := endpointLogRequestSchema(t, configure)
	if configureBody["additionalProperties"] != false {
		t.Fatalf("configure request schema is open: %#v", configureBody)
	}
	configureProperties := configureBody["properties"].(map[string]any)
	if configureProperties["state"].(map[string]any)["enum"].([]any)[1] != "enabled" {
		t.Fatalf("configure state schema = %#v", configureProperties["state"])
	}
	if configureProperties["expiresInSeconds"].(map[string]any)["maximum"] != float64(endpointlogcontract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds) {
		t.Fatalf("configure expiry schema = %#v", configureProperties["expiresInSeconds"])
	}
	if configureProperties["expectedRevision"].(map[string]any)["minimum"] != float64(0) {
		t.Fatalf("configure expected revision schema = %#v", configureProperties["expectedRevision"])
	}
	assertEndpointLogResponseSchemaRef(t, configure, "200", "EndpointLogStreamOwnerConfigurationV1")
	assertEndpointLogResponses(t, configure, "200", "400", "401", "403", "405", "409", "503")

	configurationRead := operations["/api/v1/devices/{deviceId}/endpoint-log-stream"]["get"]
	assertEndpointLogSecurity(t, configurationRead, "BrowserSessionCookie", "BrowserCSRFCookie")
	assertEndpointLogParameter(t, configurationRead, "deviceId", "path", true)
	assertEndpointLogParameter(t, configurationRead, "X-CSRF-Token", "header", true)
	assertEndpointLogResponseSchemaRef(t, configurationRead, "200", "EndpointLogStreamOwnerConfigurationV1")
	assertEndpointLogResponses(t, configurationRead, "200", "400", "401", "403", "405", "503")

	query := operations["/api/v1/devices/{deviceId}/endpoint-log-stream/records"]["get"]
	assertEndpointLogSecurity(t, query, "BrowserSessionCookie", "BrowserCSRFCookie")
	assertEndpointLogParameter(t, query, "deviceId", "path", true)
	for _, name := range []string{"from", "to"} {
		assertEndpointLogParameter(t, query, name, "query", true)
	}
	assertEndpointLogParameter(t, query, "X-CSRF-Token", "header", true)
	assertEndpointLogResponseSchemaRef(t, query, "200", "EndpointLogStreamQueryResponseV1")
	assertEndpointLogResponses(t, query, "200", "400", "401", "403", "405", "503")
	assertEndpointLogExactInputOnly(t, response.Body.Bytes(), query, document.Components.Schemas)

	for _, name := range []string{"EndpointLogStreamConfigurationV1", "EndpointLogStreamOwnerConfigurationV1", "EndpointLogBatchV1", "EndpointLogBatchReceiptV1", "EndpointLogStreamRecordV1", "EndpointLogStreamQueryResponseV1"} {
		if document.Components.Schemas[name] == nil {
			t.Fatalf("OpenAPI omits endpoint-log schema %q", name)
		}
	}
	configurationSchema := document.Components.Schemas["EndpointLogStreamConfigurationV1"]
	if configurationSchema["additionalProperties"] != false {
		t.Fatalf("configuration schema is open: %#v", configurationSchema)
	}
	if configurationSchema["properties"].(map[string]any)["schemaId"].(map[string]any)["const"] != "urn:brewmdm:protocol:endpoint-log-stream-configuration:v1" {
		t.Fatalf("configuration schema id = %#v", configurationSchema["properties"].(map[string]any)["schemaId"])
	}
	ownerSchema := document.Components.Schemas["EndpointLogStreamOwnerConfigurationV1"]
	if ownerSchema["additionalProperties"] != false {
		t.Fatalf("owner configuration schema is open: %#v", ownerSchema)
	}
	ownerProperties := ownerSchema["properties"].(map[string]any)
	ownerConfiguration := ownerProperties["configuration"].(map[string]any)
	ownerVariants := ownerConfiguration["oneOf"].([]any)
	if len(ownerVariants) != 2 {
		t.Fatalf("owner configuration variants = %#v, want virtual and persisted variants", ownerVariants)
	}
	virtual := ownerVariants[0].(map[string]any)
	virtualProperties := virtual["properties"].(map[string]any)
	if virtual["additionalProperties"] != false || virtualProperties["state"].(map[string]any)["const"] != "disabled" || virtualProperties["revision"].(map[string]any)["const"] != float64(0) {
		t.Fatalf("virtual owner configuration schema = %#v", virtual)
	}
	persisted := ownerVariants[1].(map[string]any)
	persistedProperties := persisted["properties"].(map[string]any)
	if persisted["additionalProperties"] != false || persistedProperties["issuedAt"].(map[string]any)["format"] != "date-time" || persistedProperties["expiresAt"].(map[string]any)["format"] != "date-time" || persistedProperties["revision"].(map[string]any)["minimum"] != float64(1) {
		t.Fatalf("persisted owner configuration schema = %#v", persisted)
	}
	recordSchema := document.Components.Schemas["EndpointLogStreamRecordV1"]
	if recordSchema["additionalProperties"] != false {
		t.Fatalf("record schema is open: %#v", recordSchema)
	}
	recordProperties := recordSchema["properties"].(map[string]any)
	if len(recordProperties) != 7 {
		t.Fatalf("record schema properties = %#v, want exactly seven fields", recordProperties)
	}
	for _, name := range []string{"deviceId", "occurredAt", "component", "event", "stage", "cause", "disposition"} {
		if recordProperties[name] == nil {
			t.Fatalf("record schema omits property %q: %#v", name, recordProperties)
		}
	}
	for _, name := range []string{"DeviceID", "OccurredAt", "Component", "Event", "Stage", "Cause", "Disposition"} {
		if recordProperties[name] != nil {
			t.Fatalf("record schema unexpectedly contains Go property %q: %#v", name, recordProperties)
		}
	}
	required := recordSchema["required"].([]any)
	if len(required) != 4 {
		t.Fatalf("record required properties = %#v, want four required fields", required)
	}
	for _, name := range []string{"deviceId", "occurredAt", "component", "event"} {
		found := false
		for _, value := range required {
			if value == name {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("record required properties = %#v, missing %q", required, name)
		}
	}
}

func assertEndpointLogExactInputOnly(t *testing.T, raw []byte, query map[string]any, schemas map[string]map[string]any) {
	t.Helper()
	assertEndpointLogParameter(t, query, "cause", "query", false)
	var causeSchema any
	for _, value := range query["parameters"].([]any) {
		param := value.(map[string]any)
		if param["name"] == "cause" && param["in"] == "query" {
			causeSchema = param["schema"]
		}
	}
	const location = "https://example.test/owner-query-cause.json"
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(location, causeSchema); err != nil {
		t.Fatal(err)
	}
	input, err := compiler.Compile(location)
	if err != nil {
		t.Fatal(err)
	}
	for _, cause := range []string{"resolve-content-type", "resolve-content-encoding", "resolve-cache-control", "resolve-wire-contract"} {
		if err := input.Validate(cause); err != nil {
			t.Errorf("owner cause parameter rejects %q: %v", cause, err)
		}
		if bytes.Count(raw, []byte(`"`+cause+`"`)) != 1 {
			t.Errorf("%q must appear only once, in the owner cause input", cause)
		}
	}
	if input.Validate("invalid-response") != nil || input.Validate("http-503") != nil || input.Validate("resolve-unknown") == nil || input.Validate([]any{"resolve-content-type"}) == nil {
		t.Error("owner cause input changed legacy causes or allows unknown/non-singleton input")
	}
	var frozen map[string]any
	if err := json.Unmarshal(frozenEndpointLogResponse, &frozen); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(schemas["EndpointLogStreamRecordV1"], frozen["$defs"].(map[string]any)["EndpointLogStreamRecordV1"]) {
		t.Error("published V1 record schema differs from the pre-change schema")
	}
	delete(frozen, "$defs")
	delete(frozen, "$schema")
	frozen["properties"].(map[string]any)["records"].(map[string]any)["items"] = map[string]any{"$ref": "#/components/schemas/EndpointLogStreamRecordV1"}
	if !reflect.DeepEqual(schemas["EndpointLogStreamQueryResponseV1"], frozen) {
		t.Error("published V1 query response schema differs from the pre-change schema")
	}
}

func assertEndpointLogSecurity(t *testing.T, operation map[string]any, schemes ...string) {
	t.Helper()
	security, ok := operation["security"].([]any)
	if !ok || len(security) != 1 {
		t.Fatalf("operation security = %#v", operation["security"])
	}
	entry := security[0].(map[string]any)
	if len(entry) != len(schemes) {
		t.Fatalf("operation security = %#v, want %#v", entry, schemes)
	}
	for _, scheme := range schemes {
		if _, ok := entry[scheme]; !ok {
			t.Fatalf("operation security = %#v, missing %q", entry, scheme)
		}
	}
}

func assertEndpointLogResponses(t *testing.T, operation map[string]any, statuses ...string) {
	t.Helper()
	responses := operation["responses"].(map[string]any)
	if len(responses) != len(statuses) {
		t.Fatalf("operation responses = %#v, want statuses %#v", responses, statuses)
	}
	for _, status := range statuses {
		if responses[status] == nil {
			t.Fatalf("operation responses = %#v, missing %s", responses, status)
		}
	}
}

func assertEndpointLogParameter(t *testing.T, operation map[string]any, name, in string, required bool) {
	t.Helper()
	parameters, ok := operation["parameters"].([]any)
	if !ok {
		t.Fatalf("operation %s parameters = %#v", name, operation["parameters"])
	}
	for _, raw := range parameters {
		parameter := raw.(map[string]any)
		if parameter["name"] == name && parameter["in"] == in && parameter["required"] == required {
			return
		}
	}
	t.Fatalf("operation parameters = %#v, missing %s %s required=%t", parameters, in, name, required)
}

func endpointLogRequestSchema(t *testing.T, operation map[string]any) map[string]any {
	t.Helper()
	body := operation["requestBody"].(map[string]any)
	content := body["content"].(map[string]any)
	media := content["application/json"].(map[string]any)
	return media["schema"].(map[string]any)
}

func assertEndpointLogResponseSchemaRef(t *testing.T, operation map[string]any, status, name string) {
	t.Helper()
	responses := operation["responses"].(map[string]any)
	response := responses[status].(map[string]any)
	content := response["content"].(map[string]any)
	media := content["application/json"].(map[string]any)
	schema := media["schema"].(map[string]any)
	if schema["$ref"] != "#/components/schemas/"+name {
		t.Fatalf("response %s schema = %#v, want %s", status, schema, name)
	}
}
