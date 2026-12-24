package httpapi

import "testing"

func TestWaveFourOpenAPIIsMountedOnlyWithClosedDomainHandlers(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, true, true, true, false)
	paths := document["paths"].(map[string]any)
	want := map[string][]string{
		"/api/v1/admission/quotas":   {"get"},
		"/api/v1/oidc/connection":    {"get"},
		"/api/v1/retention/policy":   {"get", "post"},
		"/api/v1/auth/oidc/start":    {"get"},
		"/api/v1/auth/oidc/callback": {"get"},
	}
	for path, methods := range want {
		operations, ok := paths[path].(map[string]any)
		if !ok {
			t.Fatalf("OpenAPI missing mounted Wave 4 path %q", path)
		}
		for _, method := range methods {
			operation, ok := operations[method].(map[string]any)
			if !ok || len(operation["responses"].(map[string]any)) == 0 {
				t.Fatalf("OpenAPI operation %s %s = %#v", method, path, operations[method])
			}
		}
	}

	components := document["components"].(map[string]any)
	schemas := components["schemas"].(map[string]any)
	for _, name := range []string{"AdmissionQuotaStatusV1", "RetentionRuntimePolicyV1"} {
		schema, ok := schemas[name].(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Fatalf("OpenAPI missing closed Wave 4 schema %q: %#v", name, schemas[name])
		}
	}

	unmounted := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)["paths"].(map[string]any)
	for path := range want {
		if _, ok := unmounted[path]; ok {
			t.Fatalf("OpenAPI exposed unmounted Wave 4 path %q", path)
		}
	}
}

func TestWaveFourOpenAPIDeclaresRuntimeFailureStatuses(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, true, true, true, false)
	paths := document["paths"].(map[string]any)

	operations := []struct {
		path   string
		method string
	}{
		{path: "/api/v1/admission/quotas", method: "get"},
		{path: "/api/v1/oidc/connection", method: "get"},
		{path: "/api/v1/auth/oidc/start", method: "get"},
		{path: "/api/v1/auth/oidc/callback", method: "get"},
		{path: "/api/v1/retention/policy", method: "get"},
		{path: "/api/v1/retention/policy", method: "post"},
	}
	for _, candidate := range operations {
		responses := paths[candidate.path].(map[string]any)[candidate.method].(map[string]any)["responses"].(map[string]any)
		if responses["405"] == nil {
			t.Errorf("OpenAPI %s %s omits runtime 405: %#v", candidate.method, candidate.path, responses)
		}
	}

	startResponses := paths["/api/v1/auth/oidc/start"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)
	if startResponses["429"] == nil {
		t.Fatalf("OpenAPI OIDC start omits admission 429: %#v", startResponses)
	}
}
