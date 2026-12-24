package httpapi

import (
	"errors"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
)

var errBoundaryProbe = errors.New("private failure that must never cross the HTTP boundary")

// The public /api/v1/openapi.json document is unauthenticated and is the API
// reference. addOpenAPIErrorSchemas once panicked on a response entry that its
// caller had never declared, and no test built the whole document. These tests
// therefore assert the assembly, not the strings.

func newOpenAPITestDocument() map[string]any {
	return map[string]any{
		"openapi":    "3.1.0",
		"info":       map[string]any{"title": "test", "version": "v1"},
		"paths":      map[string]any{},
		"components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}},
	}
}

// addOpenAPIErrorSchemas must declare a status its caller asks for even when the
// operation builder did not pre-seed it. waveSixBrowserOperation emits only the
// success code plus 400, 401, 403, 409 and 503 -- never 404 -- and three
// maintenance-window operations ask for a 404 schema.
func TestAddOpenAPIErrorSchemasDeclaresAbsentStatus(t *testing.T) {
	t.Parallel()
	operation := waveSixBrowserOperation("probe", nil, nil, "200")
	responses, ok := operation["responses"].(map[string]any)
	if !ok {
		t.Fatal("waveSixBrowserOperation must build a responses map")
	}
	if _, seeded := responses["404"]; seeded {
		t.Skip("waveSixBrowserOperation now seeds 404; this test guards the unseeded case")
	}

	addOpenAPIErrorSchemas(operation, map[string]string{"404": "not-found"})

	response, ok := responses["404"].(map[string]any)
	if !ok {
		t.Fatal("a requested status must be declared even when the builder omitted it")
	}
	content, ok := response["content"].(map[string]any)
	if !ok {
		t.Fatal("the declared status must carry an error schema")
	}
	media, ok := content["application/json"].(map[string]any)
	if !ok {
		t.Fatal("the error schema must be published as application/json")
	}
	schema, ok := media["schema"].(map[string]any)
	if !ok {
		t.Fatal("the media type must carry a schema")
	}
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("the error schema must declare properties")
	}
	errorProperty, ok := properties["error"].(map[string]any)
	if !ok {
		t.Fatal("the error schema must declare an error property")
	}
	if errorProperty["const"] != "not-found" {
		t.Fatalf("error const = %v, want not-found", errorProperty["const"])
	}
	if response["headers"] == nil {
		t.Fatal("the declared status must carry the no-store header contract")
	}
}

// The exact production reproduction: this call panicked, which tore the
// connection mid-write and surfaced as a 502 through the ingress.
func TestMaintenanceWindowOpenAPIAssembles(t *testing.T) {
	t.Parallel()
	document := newOpenAPITestDocument()

	addMaintenanceWindowOpenAPI(document)

	paths, ok := document["paths"].(map[string]any)
	if !ok {
		t.Fatal("the contribution must keep the paths map")
	}
	if len(paths) == 0 {
		t.Fatal("the contribution must publish at least one path")
	}
	for path, operations := range paths {
		byMethod, ok := operations.(map[string]any)
		if !ok {
			t.Fatalf("%s: operations must be a map", path)
		}
		for method, operation := range byMethod {
			fields, ok := operation.(map[string]any)
			if !ok {
				t.Fatalf("%s %s: operation must be a map", method, path)
			}
			responses, ok := fields["responses"].(map[string]any)
			if !ok {
				t.Fatalf("%s %s: operation must declare responses", method, path)
			}
			for status, response := range responses {
				if _, ok := response.(map[string]any); !ok {
					t.Fatalf("%s %s: response %s is %T, not an object", method, path, status, response)
				}
			}
		}
	}
}

// writeFailure sends error, cause, retryable and requestId on every route, plus
// parameter on a schema rejection that names one. The shared error schema is
// closed, so a field it does not declare fails every captured error body. This
// validates real writeFailure captures against what addOpenAPIErrorSchemas
// publishes, so the schema cannot drift from the writer again.
func TestAddOpenAPIErrorSchemasDescribeWriteFailureBodies(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		failures FailureSet
		status   int
		code     string
	}{
		{"invalid-request", FailureSet{Schema: errBoundaryProbe}, 400, "invalid-request"},
		{"invalid-request with parameter", FailureSet{Schema: errBoundaryProbe, Parameter: "pageSize"}, 400, "invalid-request"},
		{"unauthorized", FailureSet{Authentication: errBoundaryProbe}, 401, "unauthorized"},
		{"forbidden", FailureSet{Authorization: errBoundaryProbe}, 403, "forbidden"},
		{"not-found", FailureSet{Resource: errBoundaryProbe}, 404, "not-found"},
		{"invalid-state", FailureSet{State: errBoundaryProbe}, 409, "invalid-state"},
		{"rate-limited", FailureSet{Budget: errBoundaryProbe}, 429, "rate-limited"},
		{"unavailable", FailureSet{Dependency: errBoundaryProbe}, 503, "unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status := strconv.Itoa(tc.status)
			operation := waveSixBrowserOperation("probe", nil, nil, "200")
			addOpenAPIErrorSchemas(operation, map[string]string{status: tc.code})
			document := newOpenAPITestDocument()
			document["paths"] = map[string]any{"/probe": map[string]any{"get": operation}}

			recorder := httptest.NewRecorder()
			writeFailure(recorder, tc.failures)
			if recorder.Code != tc.status {
				t.Fatalf("writeFailure status = %d, want %d", recorder.Code, tc.status)
			}
			if err := validateLayerResponse(t, document, "/probe", "get", status, recorder.Body.Bytes()); err != nil {
				t.Fatalf("captured %s body %s violates the published error schema: %v", status, recorder.Body.String(), err)
			}
		})
	}
}

// The schema states what the writer guarantees: four fields on every body and
// parameter only when a schema rejection names one.
func TestAddOpenAPIErrorSchemaFieldContract(t *testing.T) {
	t.Parallel()
	operation := waveSixBrowserOperation("probe", nil, nil, "200")
	addOpenAPIErrorSchemas(operation, map[string]string{"503": "unavailable"})
	schema := operation["responses"].(map[string]any)["503"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)

	required, _ := schema["required"].([]string)
	if !reflect.DeepEqual(required, []string{"error", "cause", "retryable", "requestId"}) {
		t.Fatalf("required = %v, want error, cause, retryable, requestId", required)
	}
	properties := schema["properties"].(map[string]any)
	wantTypes := map[string]string{"cause": "string", "retryable": "boolean", "requestId": "string", "parameter": "string"}
	for name, want := range wantTypes {
		property, ok := properties[name].(map[string]any)
		if !ok || property["type"] != want {
			t.Fatalf("property %s = %v, want type %s", name, properties[name], want)
		}
	}
	if schema["additionalProperties"] != false {
		t.Fatal("the shared error schema must stay closed")
	}
}
