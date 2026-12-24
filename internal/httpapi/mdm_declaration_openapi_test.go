package httpapi

import (
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTypedMDMReadOpenAPIDocumentsClosedValuesAndProvenance(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMDeviceFactsOpenAPI(document)
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"/api/v1/devices/{deviceId}/mdm"`) || !strings.Contains(string(encoded), `"required":["deviceFacts","agentPackages"]`) {
		t.Fatal("existing device read does not document required typed facts")
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	if len(schemas["MDMTypedDeviceFacts"].(map[string]any)["oneOf"].([]any)) != 5 {
		t.Fatal("legacy/current version dispatch missing")
	}
	for _, format := range []struct {
		name    string
		version int
	}{{"MDMTypedDeviceFactsV2", 2}, {"MDMTypedDeviceFactsV3", 3}, {"MDMTypedDeviceFactsV4", 4}, {"MDMTypedDeviceFactsV5", 5}, {"MDMTypedDeviceFactsV6", 6}} {
		typed := schemas[format.name].(map[string]any)
		if typed["additionalProperties"] != false {
			t.Fatal("typed document schema is open")
		}
		if typed["properties"].(map[string]any)["schemaVersion"].(map[string]any)["const"] != format.version {
			t.Fatal("versioned registry identity changed")
		}
		items := typed["properties"].(map[string]any)["items"].(map[string]any)
		for _, variant := range items["items"].(map[string]any)["oneOf"].([]any) {
			item := variant.(map[string]any)
			properties := item["properties"].(map[string]any)
			if item["additionalProperties"] != false || properties["observedAt"] == nil || properties["reportId"] == nil {
				t.Fatal("typed item lost strict provenance contract")
			}
			name := properties["statusItem"].(map[string]any)["const"].(string)
			if name == "softwareupdate.install-reason" || name == "softwareupdate.pending-version" || name == "softwareupdate.failure-reason" {
				value := properties["value"].(map[string]any)["anyOf"].([]any)[0].(map[string]any)
				if value["type"] != "object" || value["additionalProperties"] != false || value["required"] == nil {
					t.Fatalf("dictionary schema is not closed and explicit: %+v", value)
				}
			}
			if name == "services.background-task" {
				if format.version < 3 {
					t.Fatal("background tasks mutated retained v2")
				}
				record := properties["value"].(map[string]any)["anyOf"].([]any)[0].(map[string]any)["items"].(map[string]any)
				launchd := record["properties"].(map[string]any)["launchd"].(map[string]any)
				if record["additionalProperties"] != false || launchd["additionalProperties"] != false || launchd["properties"].(map[string]any)["program-arguments"] != nil {
					t.Fatal("background projection is open or exposes arguments")
				}
			}
			if name == "security.certificate.list" {
				record := properties["value"].(map[string]any)["anyOf"].([]any)[0].(map[string]any)["items"].(map[string]any)
				if record["additionalProperties"] != false || record["properties"].(map[string]any)["data"] != nil {
					t.Fatal("certificate schema permits DER leakage")
				}
			}
		}
	}
}

func TestMDMDeclarationOpenAPIIsClosedAndDocumentsReplayContract(t *testing.T) {
	t.Parallel()
	document := map[string]any{
		"paths": map[string]any{},
		"components": map[string]any{
			"schemas":         map[string]any{},
			"securitySchemes": map[string]any{},
		},
	}
	addMDMDeclarationOpenAPI(document)
	paths := document["paths"].(map[string]any)
	wantPaths := []string{
		"/api/v1/mdm/declarations",
		"/api/v1/mdm/declarations/assignments",
		"/api/v1/mdm/declarations/unassignments",
		"/api/v1/mdm/enrolments/{enrolmentId}/declarative-management",
		"/api/v1/mdm/enrolments/{enrolmentId}/declarative-management/sync",
	}
	for _, pathName := range wantPaths {
		path, ok := paths[pathName].(map[string]any)
		if !ok {
			t.Fatalf("OpenAPI path %q absent", pathName)
		}
		operation, ok := path["post"].(map[string]any)
		if !ok {
			t.Fatalf("OpenAPI POST %q absent", pathName)
		}
		responses := operation["responses"].(map[string]any)
		for _, status := range []string{"400", "401", "403", "409", "503"} {
			if responses[status] == nil {
				t.Fatalf("OpenAPI %q lacks %s response", pathName, status)
			}
		}
		parameters := operation["parameters"].([]map[string]any)
		for _, name := range []string{"X-CSRF-Token", "Idempotency-Key", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
			if !openAPIParameterRequired(parameters, name, "header") {
				t.Fatalf("OpenAPI %q lacks required %s header", pathName, name)
			}
		}
		if (pathName == wantPaths[3] || pathName == wantPaths[4]) && !openAPIParameterRequired(parameters, "enrolmentId", "path") {
			t.Fatalf("OpenAPI enrolment path lacks required enrolmentId: %s", pathName)
		}
	}
	if success := paths[wantPaths[0]].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)["200"]; success == nil {
		t.Fatal("save success response absent")
	}
	unassignConflict, _ := json.Marshal(paths[wantPaths[2]].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)["409"])
	if !strings.Contains(string(unassignConflict), "MDMDeclarationUnassignConflict") || !strings.Contains(string(unassignConflict), "MDMUpdateDeadlineConflict") {
		t.Fatalf("unassignment 409 does not name the cohort-owned cause beside the deadline conflict: %s", unassignConflict)
	}
	causes, _ := json.Marshal(document["components"].(map[string]any)["schemas"].(map[string]any)["MDMDeclarationUnassignConflict"])
	if !strings.Contains(string(causes), `"enum":["cohort-owned-assignment","standing-owned-assignment"]`) || !strings.Contains(string(causes), `"additionalProperties":false`) {
		t.Fatalf("named unassignment cause is not a closed enumeration: %s", causes)
	}
	if success := paths[wantPaths[3]].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)["202"]; success == nil {
		t.Fatal("enable 202 success response absent")
	}
	if success := paths[wantPaths[4]].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)["202"]; success == nil {
		t.Fatal("sync 202 success response absent")
	}
	enable := paths[wantPaths[3]].(map[string]any)["post"].(map[string]any)
	if !strings.Contains(enable["description"].(string), "cannot be turned off") || !strings.Contains(enable["description"].(string), "queue acceptance") {
		t.Fatalf("enable description omits irreversible/queue contract: %s", enable["description"])
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"MDMDeclarationSaveRequest", "MDMDeclarationSaveResponse", "MDMDeclarationAssignmentRequest", "MDMDeclarationAssignmentResponse", "MDMDeclarationUnassignmentResponse", "MDMDeclarativeEnableRequest", "MDMDeclarativeEnableResponse", "MDMDeclarativeSyncRequest", "MDMDeclarativeSyncResponse"} {
		schema, ok := schemas[name].(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Fatalf("schema %q = %#v, want closed object", name, schema)
		}
	}
	saveRequest := schemas["MDMDeclarationSaveRequest"].(map[string]any)
	payload := saveRequest["properties"].(map[string]any)["payload"].(map[string]any)
	if payload["contentEncoding"] != "base64" || payload["maxLength"] != 43692 {
		t.Fatalf("payload schema = %#v, want padded base64 size contract", payload)
	}
	enableRequest := schemas["MDMDeclarativeEnableRequest"].(map[string]any)
	if enableRequest["properties"].(map[string]any)["acknowledgeIrreversible"].(map[string]any)["const"] != true {
		t.Fatal("enable request does not require literal acknowledgement")
	}
	syncRequest := schemas["MDMDeclarativeSyncRequest"].(map[string]any)
	_, hasRequired := syncRequest["required"]
	if len(syncRequest["properties"].(map[string]any)) != 0 || hasRequired {
		t.Fatalf("sync request schema = %#v, want empty closed object", syncRequest)
	}
	syncOperation := paths[wantPaths[4]].(map[string]any)["post"].(map[string]any)
	syncDescription := syncOperation["description"].(string)
	if !strings.Contains(syncDescription, "mdm.remote-operations") || !strings.Contains(syncDescription, "without step-up") || !strings.Contains(syncDescription, "never enables DDM") || strings.Contains(syncDescription, "OperationsCreate") {
		t.Fatalf("sync description does not preserve sync-only authority: %s", syncDescription)
	}
}

// Compile the operation's published contract, then validate actual writeResult
// envelopes. The DB-backed baseline test uses this same contract on authenticated
// assignment responses, rather than substituting these shape probes for effects.
func compileDeclarationBadRequestSchema(t *testing.T, path string) *jsonschema.Schema {
	t.Helper()
	document := newOpenAPITestDocument()
	addMDMDeclarationOpenAPI(document)
	root := document["paths"].(map[string]any)[path].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)["400"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	encoded, err := json.Marshal(map[string]any{"components": document["components"], "allOf": []any{root}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("https://example.test/declaration-refusal", decoded); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://example.test/declaration-refusal")
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

func TestMDMDeclarationOpenAPISafeSupervisionRefusal(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/api/v1/mdm/declarations", "/api/v1/mdm/declarations/assignments", "/api/v1/mdm/declarations/unassignments", "/api/v1/mdm/enrolments/{enrolmentId}/declarative-management", "/api/v1/mdm/enrolments/{enrolmentId}/declarative-management/sync"} {
		t.Run(path, func(t *testing.T) {
			compiled := compileDeclarationBadRequestSchema(t, path)
			for _, failure := range []error{declarative.ErrOperatorInvalidRequest, errors.Join(declarative.ErrOperatorInvalidRequest, mdmschema.ErrSupervisionRequired), errors.Join(declarative.ErrOperatorInvalidRequest, mdmschema.ErrKnownSupervisionRequired)} {
				response := httptest.NewRecorder()
				(mdmDeclarationRoutes{}).writeResult(response, declarative.OperatorResult{}, failure)
				var value map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
					t.Fatal(err)
				}
				if response.Code != 400 || response.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("bad response %d %s", response.Code, response.Body)
				}
				if err := compiled.Validate(value); err != nil {
					t.Errorf("actual refusal %s violates published contract: %v", response.Body, err)
				}
				for _, mutation := range []string{"unknown property", "raw diagnostics", "retryable", "missing requestId", "wrong error"} {
					altered := make(map[string]any, len(value))
					for key, item := range value {
						altered[key] = item
					}
					switch mutation {
					case "unknown property":
						altered["diagnostic"] = "internal"
					case "raw diagnostics":
						altered["cause"] = "internal schema/table diagnostic"
					case "retryable":
						altered["retryable"] = true
					case "missing requestId":
						delete(altered, "requestId")
					case "wrong error":
						altered["error"] = "unavailable"
					}
					if err := compiled.Validate(altered); err == nil {
						t.Errorf("closed refusal accepted %s: %+v", mutation, altered)
					}
				}
			}
		})
	}
	// The generic helper stays free of the declaration-only cause enum and
	// retryable constant; it publishes the full shared error body (BMC-0321).
	unrelated := waveSixBrowserOperation("unrelated", nil, nil, "200")
	addOpenAPIErrorSchemas(unrelated, map[string]string{"400": "invalid-request"})
	root := unrelated["responses"].(map[string]any)["400"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := root["properties"].(map[string]any)
	if root["additionalProperties"] != false || len(properties) != 5 {
		t.Fatal("global error contract changed")
	}
	if _, narrowed := properties["cause"].(map[string]any)["enum"]; narrowed {
		t.Fatal("the generic cause must not adopt the declaration-only enum")
	}
	if _, narrowed := properties["retryable"].(map[string]any)["const"]; narrowed {
		t.Fatal("the generic retryable must not adopt the declaration-only constant")
	}
}

func openAPIParameterRequired(parameters []map[string]any, name, location string) bool {
	for _, parameter := range parameters {
		if parameter["name"] == name && parameter["in"] == location && parameter["required"] == true {
			return true
		}
	}
	return false
}
