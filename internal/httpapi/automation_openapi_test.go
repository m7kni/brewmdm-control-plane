package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/licenceevidence"
)

// Check the serialised document a generator reads, including the response
// bodies it needs to carry a device or script ID to the next call.
func TestAutomationOpenAPI(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	composeFullManifestRouter(t, oidcOnlyManifestConfig(t)).ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/openapi.json", nil))
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	at := func(value any, keys ...string) any {
		for _, key := range keys {
			value = apiReferenceResolve(doc, apiReferenceMap(value))[key]
		}
		return value
	}
	evidence := at(doc, "paths", "/api/v1/agent/install-candidate-licence-evidence", "post", "requestBody", "content", "application/json", "schema")
	if at(evidence, "properties", "schemaId", "const") != licenceevidence.SchemaIDV1 ||
		at(evidence, "properties", "packages", "maxItems") != float64(licenceevidence.InstallCandidateLicenceV1PackageEvidenceEntries) {
		t.Error("a generator cannot resolve the pinned licence evidence request locally")
	}
	requireParameter := func(path, method, in, name string) {
		t.Helper()
		params, _ := at(doc, "paths", path, method, "parameters").([]any)
		for _, param := range params {
			if at(param, "name") == name && at(param, "in") == in && at(param, "required") == true {
				return
			}
		}
		t.Errorf("%s %s missing required %s %s", method, path, in, name)
	}
	for _, path := range []string{"/api/v1/device-groups", "/api/v1/device-groups/{groupId}/revisions"} {
		requireParameter(path, "post", "header", "Idempotency-Key")
	}
	const report = "/api/v1/reports/{type}"
	requireParameter(report, "get", "path", "type")
	requireParameter(report, "get", "query", "start")
	requireParameter(report, "get", "query", "end")
	if at(doc, "paths", report, "get", "responses", "200", "content", "text/csv", "schema", "type") != "string" {
		t.Error("report export missing CSV response")
	}
	const runs = "/api/v1/scripts/{scriptId}/runs"
	requireParameter(runs, "get", "path", "scriptId")
	requireParameter(runs, "post", "path", "scriptId")
	const deviceRuns = "/api/v1/devices/{deviceId}/script-runs"
	requireParameter(deviceRuns, "get", "path", "deviceId")
	if at(doc, "paths", deviceRuns, "get", "responses", "404") == nil {
		t.Errorf("GET %s missing 404 response for an out-of-scope device", deviceRuns)
	}
	for _, tc := range []struct{ path, method, code, list, field, kind string }{
		{"/api/v1/scripts", "get", "200", "items", "latestRevision", "integer"},
		{runs, "post", "201", "requests", "agentUpdateNeeded", "boolean"},
		{runs, "get", "200", "items", "outcome", "string"},
	} {
		responses := at(doc, "paths", tc.path, tc.method, "responses")
		if at(responses, tc.code, "content", "application/json", "schema", "properties", tc.list, "items", "properties", tc.field, "type") != tc.kind {
			t.Errorf("%s %s missing typed %s.%s", tc.method, tc.path, tc.list, tc.field)
		}
		if at(responses, "429", "headers", "Retry-After", "schema", "type") != "integer" {
			t.Errorf("%s %s missing the rate limit and retry delay", tc.method, tc.path)
		}
		if at(responses, "401") == nil || at(responses, "503") == nil {
			t.Errorf("%s %s missing authentication or service error", tc.method, tc.path)
		}
	}
}
