package httpapi

import (
	"strings"
	"testing"
)

func TestConfigurableRetentionOpenAPIStatesEffectivePolicyAndMutation(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addConfigurableRetentionOpenAPI(document)
	paths := document["paths"].(map[string]any)
	path, ok := paths["/api/v1/governance/retention-policy"].(map[string]any)
	if !ok || path["get"] == nil || path["put"] == nil {
		t.Fatalf("retention policy path = %#v", path)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	if schemas["StatedRetentionPolicyV1"] == nil {
		t.Fatal("stated retention policy schema absent")
	}
	get := path["get"].(map[string]any)
	put := path["put"].(map[string]any)
	if !hasOpenAPIParameter(get, "X-CSRF-Token") {
		t.Fatal("GET does not state the required CSRF header")
	}
	for _, parameter := range []string{"X-CSRF-Token", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Idempotency-Key"} {
		if !hasOpenAPIParameter(put, parameter) {
			t.Fatalf("PUT does not state required %s parameter", parameter)
		}
	}
	// Retention writes are routine since owner decision P4 (#1550): the
	// contract names the native Owner credential and no passkey freshness.
	if description := put["description"].(string); put["requestBody"] == nil || !strings.Contains(description, "native Owner credential") || strings.Contains(description, "fresh") {
		t.Fatalf("PUT mutation contract = %#v", put)
	}
	for _, operation := range []map[string]any{get, put} {
		responses := operation["responses"].(map[string]any)
		response := responses["200"].(map[string]any)
		if response["content"] == nil {
			t.Fatalf("success response schema absent: %#v", operation)
		}
	}
}

func hasOpenAPIParameter(operation map[string]any, name string) bool {
	parameters, _ := operation["parameters"].([]map[string]any)
	for _, parameter := range parameters {
		if parameter["name"] == name && parameter["required"] == true {
			return true
		}
	}
	return false
}
