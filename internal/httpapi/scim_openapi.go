package httpapi

func mappingChoiceSchema(key string, selector map[string]any) map[string]any {
	return map[string]any{"oneOf": []any{
		closedOpenAPIObject([]string{key, "role", "scope"}, map[string]any{
			key: selector, "role": map[string]any{"enum": []string{"operator", "auditor"}}, "scope": accessScopeSchema(),
		}),
		closedOpenAPIObject([]string{key, "role", "scope"}, map[string]any{
			key: selector, "role": map[string]any{"const": "admin"}, "scope": closedOpenAPIObject([]string{"kind"}, map[string]any{"kind": map[string]any{"const": "fleet"}}),
		}),
		closedOpenAPIObject([]string{key, "customRoleId", "scope"}, map[string]any{
			key: selector, "customRoleId": map[string]any{"type": "string", "format": "uuid"}, "scope": accessScopeSchema(),
		}),
	}}
}

func addSCIMOpenAPI(document map[string]any, config *SCIMRoutesConfig) {
	if config == nil {
		return
	}
	securitySchemes, _ := openAPIComponents(document)
	securitySchemes["SCIMBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	paths := document["paths"].(map[string]any)
	bearer := []map[string]any{{"SCIMBearer": []string{}}}
	paths["/scim/v2/ServiceProviderConfig"] = map[string]any{"get": map[string]any{"summary": "SCIM provider capabilities", "security": bearer, "responses": scimResponses("200", "Discovered")}}
	paths["/scim/v2/ResourceTypes"] = map[string]any{"get": map[string]any{"summary": "SCIM resource types", "security": bearer, "responses": scimResponses("200", "Listed")}}
	paths["/scim/v2/Schemas"] = map[string]any{"get": map[string]any{"summary": "SCIM schemas", "security": bearer, "responses": scimResponses("200", "Listed")}}
	paths["/scim/v2/Users"] = map[string]any{"get": map[string]any{"summary": "List SCIM users by userName or immutable externalId", "security": bearer, "responses": scimResponses("200", "Listed")}, "post": map[string]any{"summary": "Correlate an existing OIDC identity for SCIM provisioning", "security": bearer, "responses": scimResponses("201", "Created")}}
	paths["/scim/v2/Users/{id}"] = withUUIDPath(map[string]any{"get": map[string]any{"summary": "Get a SCIM user", "security": bearer, "responses": scimResponses("200", "Retrieved")}, "put": map[string]any{"summary": "Replace a SCIM user", "security": bearer, "responses": scimResponses("200", "Replaced")}, "patch": map[string]any{"summary": "Patch a SCIM user including active-state deactivation", "security": bearer, "responses": scimResponses("200", "Patched")}, "delete": map[string]any{"summary": "Deactivate a user and terminate active sessions without deleting evidence", "security": bearer, "responses": scimResponses("204", "Deactivated")}}, "id")
	paths["/scim/v2/Groups"] = map[string]any{"get": map[string]any{"summary": "List SCIM groups by displayName or externalId", "security": bearer, "responses": scimResponses("200", "Listed")}, "post": map[string]any{"summary": "Accept directory group membership without requiring a console role mapping", "security": bearer, "responses": scimResponses("201", "Created")}}
	paths["/scim/v2/Groups/{id}"] = withPathParameter(map[string]any{"get": map[string]any{"summary": "Get a SCIM group", "security": bearer, "responses": scimResponses("200", "Retrieved")}, "put": map[string]any{"summary": "Replace pushed directory group membership", "security": bearer, "responses": scimResponses("200", "Replaced")}, "patch": map[string]any{"summary": "Patch pushed SCIM group membership", "security": bearer, "responses": scimResponses("200", "Patched")}, "delete": map[string]any{"summary": "Remove a pushed directory group", "security": bearer, "responses": scimResponses("204", "Removed")}}, "id", map[string]any{"type": "string", "minLength": 1})
	paths["/api/v1/scim/status"] = map[string]any{"get": scimConsoleOperation("Read SCIM setup, group mappings and recent verified requests (no bearer material)", false)}
	preview := scimConsoleOperation("Preview effective console role changes for an SCIM mapping without saving it", true)
	body := mappingChoiceSchema("externalGroupId", map[string]any{"type": "string", "minLength": 1})
	preview["requestBody"] = map[string]any{"required": true, "content": responseContent("application/json", body)}
	preview["responses"].(map[string]any)["403"] = map[string]any{"description": "Forbidden"}
	preview["responses"].(map[string]any)["404"] = map[string]any{"description": "Resource not found"}
	paths["/api/v1/scim/group-mappings/preview"] = map[string]any{"post": preview}
}

func scimConsoleOperation(summary string, requiresOrigin bool) map[string]any {
	parameters := []map[string]any{
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
	}
	if requiresOrigin {
		parameters = append(parameters, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}})
	}
	return map[string]any{
		"summary": summary, "description": "Requires identity.manage in a general browser session or a full-access Owner or Admin agent credential.",
		"security":   []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": parameters,
		"responses":  scimResponses("200", "Read"),
	}
}

func scimResponses(success, description string) map[string]any {
	return map[string]any{success: map[string]any{"description": description}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Unavailable"}}
}
