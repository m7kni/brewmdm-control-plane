package httpapi

import (
	"fmt"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
)

func codeOwnershipMetadataSchema() map[string]any {
	uuid := map[string]any{"type": "string", "format": "uuid"}
	digest := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	schema := closedOpenAPIObject([]string{"state", "resourceKey", "sourceRevision", "bundleDigest", "receiptId", "lastApply", "drift", "version"}, map[string]any{
		"state":          map[string]any{"type": "string", "enum": []string{"code-owned", "suspended"}},
		"resourceKey":    map[string]any{"type": "string", "maxLength": fleetRouteBounds.ResourceKeyASCIIBytes, "pattern": "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"},
		"sourceRevision": map[string]any{"type": "string", "pattern": fmt.Sprintf("^[0-9a-f]{%d}$", fleetRouteBounds.SourceRevisionHexBytes)},
		"bundleDigest":   digest, "receiptId": uuid, "tokenId": uuid, "userId": uuid,
		"userName":  map[string]any{"type": "string"},
		"lastApply": map[string]any{"type": "string", "format": "date-time"},
		"drift":     map[string]any{"type": "string", "enum": []string{"in-sync", "different", "suspended", "unknown"}},
		"version":   map[string]any{"type": "integer", "minimum": 1},
	})
	schema["description"] = "Names who applied: tokenId for an apply token or agent credential, or userId, with userName when known, for a person in the console."
	schema["oneOf"] = []any{map[string]any{"required": []string{"tokenId"}}, map[string]any{"required": []string{"userId"}}}
	return schema
}

func nullableCodeOwnershipSchema() map[string]any {
	return map[string]any{"anyOf": []any{codeOwnershipMetadataSchema(), map[string]any{"type": "null"}}}
}

func codeOwnedConflictSchema() map[string]any {
	return closedOpenAPIObject([]string{"error", "resourceKey", "sourceRevision"}, map[string]any{
		"error":          map[string]any{"type": "string", "enum": []string{"code-owned"}},
		"resourceKey":    map[string]any{"type": "string", "maxLength": fleetRouteBounds.ResourceKeyASCIIBytes, "pattern": "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"},
		"sourceRevision": map[string]any{"type": "string", "pattern": fmt.Sprintf("^[0-9a-f]{%d}$", fleetRouteBounds.SourceRevisionHexBytes)},
	})
}

func AddCodeOwnershipOpenAPI(document map[string]any) error {
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return err
	}
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	schemas["CodeOwnershipV1"] = codeOwnershipMetadataSchema()
	schemas["CodeOwnedConflictV1"] = codeOwnedConflictSchema()
	reason := closedOpenAPIObject([]string{"reason"}, map[string]any{"reason": map[string]any{"type": "string", "minLength": 1, "maxLength": limits.GeneralStringUTF8Bytes, "description": fmt.Sprintf("Nonblank reason; at most %d UTF-8 bytes. Control characters are refused.", limits.GeneralStringUTF8Bytes)}})
	operation := waveSixBrowserOperation("Suspend code ownership with a fresh native Owner or Admin session and an immutable reason audit", reason, closedOpenAPIObject([]string{"ownership"}, map[string]any{"ownership": codeOwnershipMetadataSchema()}), "200")
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
	operation["description"] = "Browser session and double-submit CSRF required. Bearer and Idempotency-Key headers are refused. Suspension commits its audit and state atomically before any edit is possible. Only a fresh successful apply restores ownership."
	operation["parameters"] = []map[string]any{
		{"name": "resourceClass", "in": "path", "required": true, "schema": map[string]any{"type": "string", "enum": []string{"group", "brewfile", "profile_assignment", "setting", "platform_default", codeownership.PackageAssignment, codeownership.AppStoreAssignment}}},
		{"name": "resourceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
	}
	paths["/api/v1/fleet-config/ownership/{resourceClass}/{resourceId}/suspend"] = map[string]any{"post": operation}
	return nil
}

// Preserve the endpoint's existing state-conflict shape alongside the frozen
// three-field ownership refusal. Do not widen the general error API.
func addCodeOwnedConflict(operation map[string]any) {
	responses := operation["responses"].(map[string]any)
	existing := responses["409"]
	stateConflict := closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"error": map[string]any{"const": "invalid-state"}, "cause": map[string]any{"type": "string"}, "retryable": map[string]any{"type": "boolean"}, "requestId": map[string]any{"type": "string"},
	})
	response := map[string]any{"description": "State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"type": "string", "enum": []string{"no-store"}}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{stateConflict, codeOwnedConflictSchema()}}}}}
	if old, ok := existing.(map[string]any); ok {
		if content, ok := old["content"].(map[string]any); ok {
			if json, ok := content["application/json"].(map[string]any); ok {
				response["content"].(map[string]any)["application/json"].(map[string]any)["schema"] = map[string]any{"oneOf": []any{json["schema"], codeOwnedConflictSchema()}}
			}
		}
	}
	responses["409"] = response
}
