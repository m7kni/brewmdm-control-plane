package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/groups"

func addDeviceGroupAssignedItemsOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	uuidSchema := map[string]any{"type": "string", "format": "uuid"}
	item := closedOpenAPIObject([]string{"id", "name", "kind", "relation"}, map[string]any{
		"id": uuidSchema, "name": map[string]any{"type": "string"},
		"kind":     map[string]any{"type": "string", "enum": groups.AssignedItemKinds()},
		"relation": map[string]any{"type": "string", "enum": []string{"included", "excluded", "targeted"}},
	})
	response := closedOpenAPIObject([]string{"groupId", "items", "restricted", "truncated"}, map[string]any{
		"groupId": uuidSchema, "items": map[string]any{"type": "array", "items": item},
		"restricted": map[string]any{"type": "boolean", "description": "At least one source is restricted or unsupported, whether or not it has matching items. This read does not cover inactive retirement exclusions, cohort declarations or cohort update policies."},
		"truncated":  map[string]any{"type": "boolean", "description": "Visible entries exceeded a per-kind row limit or the total response byte limit."},
	})
	op := waveSixBrowserOperation("Read assigned items for one device group under group read and each item's existing source authority", nil, response, "200")
	op["operationId"] = "readDeviceGroupAssignedItems"
	op["parameters"] = []map[string]any{
		{"name": "groupId", "in": "path", "required": true, "schema": uuidSchema},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
	}
	responses := op["responses"].(map[string]any)
	delete(responses, "409")
	responses["404"] = map[string]any{"description": "Group unavailable"}
	paths["/api/v1/device-groups/{groupId}/assigned-items"] = map[string]any{"get": op}
	addBrowserSessionPaths(document, paths)
}
