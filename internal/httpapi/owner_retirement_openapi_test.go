package httpapi

import "testing"

func TestOwnerRetirementOpenAPIIsClosedAndUsesConfiguredMaximum(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addOwnerRetirementOpenAPI(document, 50)
	paths := document["paths"].(map[string]any)
	operation := paths["/api/v1/device-retirements"].(map[string]any)["post"].(map[string]any)
	security := operation["security"].([]map[string]any)
	if len(security) != 1 || security[0]["OwnerSessionCookie"] == nil || security[0]["OwnerCSRFCookie"] == nil {
		t.Fatalf("retirement OpenAPI security = %#v", security)
	}
	parameters := operation["parameters"].([]map[string]any)
	for _, requiredHeader := range []string{"X-CSRF-Token", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Idempotency-Key"} {
		found := false
		for _, parameter := range parameters {
			if parameter["name"] == requiredHeader && parameter["in"] == "header" && parameter["required"] == true {
				found = true
			}
		}
		if !found {
			t.Fatalf("retirement OpenAPI lacks required header %s: %#v", requiredHeader, parameters)
		}
	}
	request := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if request["additionalProperties"] != false {
		t.Fatalf("retirement request schema is open: %#v", request)
	}
	deviceIDs := request["properties"].(map[string]any)["deviceIds"].(map[string]any)
	if deviceIDs["minItems"] != 1 || deviceIDs["maxItems"] != uint64(50) || deviceIDs["uniqueItems"] != true {
		t.Fatalf("retirement deviceIds bounds = %#v", deviceIDs)
	}
	response := operation["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if response["additionalProperties"] != false {
		t.Fatalf("retirement response schema is open: %#v", response)
	}
	for _, status := range []string{"200", "400", "401", "403", "404", "405", "409", "503"} {
		if operation["responses"].(map[string]any)[status] == nil {
			t.Fatalf("retirement OpenAPI lacks status %s", status)
		}
	}
}
