package httpapi

import (
	"slices"
	"testing"
)

func TestWaveFiveReadOpenAPIUsesClosedAuthenticatedRoutes(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addWaveFiveReadOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/policy/revisions", "/api/v1/policy/revisions/{revision}", "/api/v1/access/users"} {
		operations, ok := paths[path].(map[string]any)
		if !ok || operations["get"] == nil {
			t.Fatalf("OpenAPI missing Wave 5 GET %s: %#v", path, operations)
		}
		operation := operations["get"].(map[string]any)
		if len(operation["security"].([]map[string]any)) != 1 {
			t.Fatalf("OpenAPI GET %s security = %#v", path, operation["security"])
		}
		responses := operation["responses"].(map[string]any)
		for _, status := range []string{"200", "400", "401", "403", "405", "503"} {
			if responses[status] == nil {
				t.Fatalf("OpenAPI GET %s omits %s", path, status)
			}
		}
	}
	wantQueryParameters := map[string][]string{
		"/api/v1/policy/revisions": {"cursor", "formulaeAdmission", "casksAdmission", "search", "sort", "direction"},
		"/api/v1/access/users":     {"cursor", "role", "state", "search", "directory", "sort", "direction"},
	}
	for path, want := range wantQueryParameters {
		operation := paths[path].(map[string]any)["get"].(map[string]any)
		parameters := operation["parameters"].([]map[string]any)
		got := make([]string, 0, len(parameters))
		for _, parameter := range parameters {
			if parameter["in"] == "query" {
				got = append(got, parameter["name"].(string))
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("OpenAPI GET %s query parameters = %#v, want %#v", path, got, want)
		}
	}
	detailParameters := paths["/api/v1/policy/revisions/{revision}"].(map[string]any)["get"].(map[string]any)["parameters"].([]map[string]any)
	if detailParameters[len(detailParameters)-1]["name"] != "revision" || detailParameters[len(detailParameters)-1]["in"] != "path" || detailParameters[len(detailParameters)-1]["required"] != true {
		t.Fatalf("policy revision deep-link parameter = %#v", detailParameters[len(detailParameters)-1])
	}
	detailResponses := paths["/api/v1/policy/revisions/{revision}"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)
	for status, code := range map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"} {
		if got := openAPIErrorCode(t, detailResponses, status); got != code {
			t.Errorf("policy revision deep-link OpenAPI %s error = %q, want %q", status, got, code)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"PolicyValueChangeV1", "PolicySetChangeV1", "PolicyChangesV1", "PolicyRevisionV1", "PolicyRevisionPageV1", "AccessUserV1", "AccessRoleCapabilitiesV1", "AccessUserPageV1"} {
		schema, ok := schemas[name].(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Fatalf("OpenAPI schema %s is not closed: %#v", name, schema)
		}
	}
	user := schemas["AccessUserV1"].(map[string]any)
	for _, field := range []string{"lastSignInMethod", "protectedOwner", "ownerProtectionReasons", "lifecycle", "roleSource", "directoryManaged", "removedAt"} {
		if !slices.Contains(user["required"].([]string), field) {
			t.Fatalf("AccessUserV1 omits required structural field %s", field)
		}
	}
	session := schemas["BrowserSessionView"].(map[string]any)
	properties := session["properties"].(map[string]any)
	capabilities := properties["capabilities"].(map[string]any)
	values := capabilities["items"].(map[string]any)["enum"].([]string)
	for _, capability := range []string{
		"fleet.read", "device.approve", "device.revoke",
		"operations.read", "operations.create", "operations.cancel",
		"policy.read", "policy.activate", "access.read", "access.mutate",
		"governance.read", "governance.mutate",
	} {
		if !slices.Contains(values, capability) {
			t.Errorf("browser session capabilities omit %q: %#v", capability, values)
		}
	}
}
