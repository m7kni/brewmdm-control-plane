package fleetbrewfilesuite

import (
	"encoding/json"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// validateLayerResponse compiles the schema actually published by the generated document.
func validateLayerResponse(t *testing.T, document map[string]any, path, method, status string, body []byte) error {
	t.Helper()
	response := document["paths"].(map[string]any)[path].(map[string]any)[method].(map[string]any)["responses"].(map[string]any)[status].(map[string]any)
	schema := response["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	resource := map[string]any{"components": document["components"], "allOf": []any{schema}}
	encoded, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("https://example.test/mdm-layer-response", decoded); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://example.test/mdm-layer-response")
	if err != nil {
		t.Fatal(err)
	}
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatal(err)
	}
	return compiled.Validate(value)
}
