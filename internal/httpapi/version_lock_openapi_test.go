package httpapi

import (
	"reflect"
	"slices"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/versionlock"
)

func TestVersionLockOpenAPIFreezesAdvisoryVisibilityContract(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addVersionLockOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/version-locks", "/api/v1/version-locks/assignments", "/api/v1/version-locks/drift", "/api/v1/version-locks/group-locks"} {
		if paths[path] == nil {
			t.Errorf("OpenAPI omitted %s", path)
		}
	}
	_, schemas := openAPIComponents(document)
	manifest := schemas["VersionLockManifestV1"].(map[string]any)
	if manifest["additionalProperties"] != false {
		t.Fatalf("manifest must be closed: %#v", manifest)
	}
	if _, found := manifest["properties"].(map[string]any)["artifactClosure"]; found {
		t.Fatal("visibility OpenAPI exposes artifact closure")
	}
	assignment := schemas["VersionLockAssignmentV1"].(map[string]any)
	if assignment["properties"].(map[string]any)["semantic"].(map[string]any)["const"] != "advisory-desired-state" {
		t.Fatal("assignment is not explicitly advisory")
	}
	get := paths["/api/v1/version-locks/drift"].(map[string]any)["get"].(map[string]any)
	response := get["responses"].(map[string]any)["200"].(map[string]any)
	body := response["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	drift := body["properties"].(map[string]any)["items"].(map[string]any)["items"].(map[string]any)
	properties := drift["properties"].(map[string]any)
	required := drift["required"].([]string)
	for _, field := range []string{"manifestDigest", "effectiveRevision", "groupId"} {
		if !slices.Contains(required, field) {
			t.Errorf("drift response does not require compared %s", field)
		}
	}
	manifestDigest, _ := properties["manifestDigest"].(map[string]any)
	if manifestDigest["type"] != "string" || manifestDigest["pattern"] != "^[0-9a-f]{64}$" {
		t.Errorf("drift response does not specify a digest: %#v", manifestDigest)
	}
	// A signed assignment row names its positive revision; a group-lock row
	// names its group instead, with a null revision.
	revision, _ := properties["effectiveRevision"].(map[string]any)
	if !reflect.DeepEqual(revision["type"], []string{"integer", "null"}) || revision["minimum"] != 1 {
		t.Errorf("drift response does not specify a positive or absent revision: %#v", revision)
	}
	group, _ := properties["groupId"].(map[string]any)
	if !reflect.DeepEqual(group["type"], []string{"string", "null"}) || group["format"] != "uuid" {
		t.Errorf("drift response does not specify the selecting group: %#v", group)
	}
	for field, format := range map[string]string{"endpointId": "uuid", "observationId": "uuid", "collectedAt": "date-time", "observedAt": "date-time"} {
		property, exists := properties[field].(map[string]any)
		if !exists || !slices.Contains(required, field) || property["format"] != format {
			t.Errorf("drift response does not require %s with format %s", field, format)
		} else if field != "endpointId" && !reflect.DeepEqual(property["type"], []string{"string", "null"}) {
			t.Errorf("drift response cannot represent unavailable %s: %#v", field, property)
		}
	}
}

func TestServedVersionLockOpenAPIMatchesProtocol(t *testing.T) {
	t.Parallel()
	_, schemas := openAPIComponents(servedAPIReferenceDocument(t))
	properties := func(schema any) map[string]any {
		return schema.(map[string]any)["properties"].(map[string]any)
	}
	manifest := properties(schemas["VersionLockManifestV1"])
	if got := manifest["schemaId"].(map[string]any)["const"]; got != protocol.ManifestSchemaIDV1 {
		t.Errorf("served version-lock manifest schema id does not match protocol: %v", got)
	}
	assignment := properties(schemas["VersionLockAssignmentV1"])
	if got := assignment["schemaId"].(map[string]any)["const"]; got != protocol.AssignmentSchemaIDV1 {
		t.Errorf("served version-lock assignment schema id does not match protocol: %v", got)
	}
	formula := properties(manifest["formulae"].(map[string]any)["items"])
	bottles := formula["bottles"].(map[string]any)
	if required := bottles["items"].(map[string]any)["required"].([]any); !slices.Contains(required, any("sha256")) || slices.Contains(required, any("upstreamSha256")) {
		t.Errorf("served bottle schema does not require the protocol checksum field: %v", required)
	}
}

func TestVersionLockGroupLockOpenAPIClosesTheChangeContract(t *testing.T) {
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addVersionLockOpenAPI(document)
	addVersionLockGroupLockOpenAPI(document)
	put := document["paths"].(map[string]any)[versionLockGroupLockPath].(map[string]any)["put"].(map[string]any)
	request := put["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if request["additionalProperties"] != false || !reflect.DeepEqual(request["required"], []string{"manifestDigest", "expectedRevision"}) {
		t.Fatalf("group lock request is not closed: %#v", request)
	}
	responses := put["responses"].(map[string]any)
	for _, status := range []string{"200", "400", "401", "403", "404", "409", "503"} {
		if responses[status] == nil {
			t.Errorf("group lock change omits %s", status)
		}
	}
	_, schemas := openAPIComponents(document)
	if lock := schemas["VersionLockGroupLockV1"].(map[string]any); lock["additionalProperties"] != false {
		t.Fatalf("group lock read is not closed: %#v", lock)
	}
}

func TestVersionLockReceiptOpenAPIContributionNamesSignedAgentContract(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addVersionLockReceiptOpenAPI(document)
	post := document["paths"].(map[string]any)["/agent/v1/version-lock/application-receipts"].(map[string]any)["post"].(map[string]any)
	request := post["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := request["properties"].(map[string]any)
	if request["additionalProperties"] != false || properties["protocolVersion"].(map[string]any)["const"] != 1 || properties["signature"].(map[string]any)["additionalProperties"] != false {
		t.Fatalf("signed receipt schema is not the closed v1 contract: %#v", request)
	}
}
