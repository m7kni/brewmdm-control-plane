package httpapi

// AddPolicyAssignmentStateOpenAPI is called by integration-owned router
// composition only when the matching owner route is mounted.
func AddPolicyAssignmentStateOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	security, schemas := openAPIComponents(document)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	schemas["PolicyAssignmentStateItemV1"] = closedOpenAPIObject([]string{"endpointId", "state"}, map[string]any{"endpointId": map[string]any{"type": "string", "format": "uuid"}, "state": map[string]any{"enum": []string{"no-policy-assigned", "policy-assigned-not-applied", "policy-applied"}}})
	schemas["PolicyAssignmentStateResponseV1"] = closedOpenAPIObject([]string{"items", "noPolicyAssignedCount"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("PolicyAssignmentStateItemV1")}, "noPolicyAssignedCount": map[string]any{"type": "integer", "minimum": 0}})
	paths["/api/v1/policy-assignment-state"] = map[string]any{"get": map[string]any{
		"summary": "Read selected effective-policy assignment state for active endpoints", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{{"name": "endpointId", "in": "query", "required": false, "explode": true, "schema": map[string]any{"type": "string", "format": "uuid"}}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}},
		"responses":  map[string]any{"200": map[string]any{"description": "Policy assignment states and fleet count", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": ref("PolicyAssignmentStateResponseV1")}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	addBrowserSessionPaths(document, paths)
}
