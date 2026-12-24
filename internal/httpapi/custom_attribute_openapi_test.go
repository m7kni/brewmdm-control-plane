package httpapi

import (
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestCustomAttributeOpenAPIUsesProtocolLimits(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addCustomAttributeOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/custom-attributes", "/api/v1/agent/custom-attributes"} {
		if paths[path] == nil {
			t.Errorf("custom attribute OpenAPI omits %s", path)
		}
	}
	_, schemas := openAPIComponents(document)
	definitions := schemas["CustomAttributeDefinitionsV1"].(map[string]any)
	items := definitions["properties"].(map[string]any)["definitions"].(map[string]any)
	if items["maxItems"] != protocol.CustomAttributesV1MaximumDefinitions {
		t.Fatalf("maximum definitions=%#v", items["maxItems"])
	}
}

func TestCustomAttributeOpenAPIDeviceFilter(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addCustomAttributeOpenAPI(document)
	path := document["paths"].(map[string]any)["/api/v1/custom-attributes"].(map[string]any)
	for _, method := range []string{"get", "post"} {
		params := path[method].(map[string]any)["parameters"].([]map[string]any)
		var filter, csrf bool
		for _, param := range params {
			if param["name"] == "deviceId" {
				filter = param["in"] == "query" && param["required"] != true && param["schema"].(map[string]any)["format"] == "uuid"
			}
			if param["name"] == "X-CSRF-Token" {
				csrf = param["required"] == true
			}
		}
		if !csrf || filter != (method == "get") {
			t.Fatalf("unexpected %s device filter or CSRF requirement", method)
		}
	}
}

func TestCustomAttributePublishOpenAPIRequiresTheExpectedRevisionAndNamesTheConflict(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addCustomAttributeOpenAPI(document)
	post := document["paths"].(map[string]any)["/api/v1/custom-attributes"].(map[string]any)["post"].(map[string]any)
	body := post["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	required, _ := body["required"].([]string)
	if len(required) != 2 || required[0] != "expectedRevision" || required[1] != "definitions" {
		t.Fatalf("publish required fields=%#v", body["required"])
	}
	if body["properties"].(map[string]any)["expectedRevision"] == nil {
		t.Fatal("publish request omits expectedRevision")
	}
	if post["responses"].(map[string]any)["409"] == nil {
		t.Fatal("publish responses omit the 409 conflict")
	}
}
