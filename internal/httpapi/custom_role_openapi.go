package httpapi

import (
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

func addCustomRoleOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	name := map[string]any{"type": "string", "minLength": 1, "maxLength": accesscontrol.AccessControlV1CustomRoleNameMaximumCodePoints}
	id := map[string]any{"type": "string", "format": "uuid"}
	revision := map[string]any{"type": "integer", "minimum": 1}
	capabilities := map[string]any{"type": "array", "uniqueItems": true, "maxItems": len(authz.Grantable().Values()), "items": map[string]any{"type": "string", "enum": authz.Grantable().Values()}}
	selected := map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "maxItems": capabilities["maxItems"], "items": capabilities["items"]}
	version := closedOpenAPIObject([]string{"id", "revision"}, map[string]any{"id": id, "revision": revision})
	definition := closedOpenAPIObject([]string{"id", "revision", "name", "capabilities", "inUse"}, map[string]any{
		"id": id, "revision": revision, "name": name, "capabilities": capabilities,
		"inUse": map[string]any{"type": "boolean", "description": "An assignment or directory group mapping prevents permission changes and retirement."},
	})
	catalogue := closedOpenAPIObject([]string{"items", "grantable", "prerequisites"}, map[string]any{
		"prerequisites": map[string]any{"type": "object", "propertyNames": capabilities["items"], "additionalProperties": selected},
		"items":         map[string]any{"type": "array", "items": definition, "maxItems": accesscontrol.AccessControlV1LiveCustomRolesMaximum}, "grantable": capabilities,
	})
	operation := func(description, code string, response, body map[string]any, existing bool) map[string]any {
		parameters := []map[string]any{
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		}
		if existing {
			parameters = append(parameters, map[string]any{"name": "roleId", "in": "path", "required": true, "schema": id})
		}
		if body != nil {
			parameters = append(parameters, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}})
		}
		responses := map[string]any{
			code:  map[string]any{"description": "Custom-role result", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": response}}},
			"400": map[string]any{"description": "Invalid transport, name or capability set"}, "401": map[string]any{"description": "Invalid session or CSRF proof"},
			"403": map[string]any{"description": "OIDC Owner or Admin session required; writes require recent identity-provider confirmation"}, "503": map[string]any{"description": "Unavailable"},
		}
		op := map[string]any{"description": description, "parameters": parameters, "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "responses": responses}
		addOpenAPIErrorSchemas(op, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
		roleError := func(description string, codes ...string) map[string]any {
			schema := closedOpenAPIObject([]string{"error"}, map[string]any{"error": map[string]any{"enum": codes}})
			return map[string]any{"description": description, "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
		}
		if body != nil {
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}}
			responses["403"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{ownerErrorBodyOpenAPI("forbidden"), ownerErrorBodyOpenAPI(stepUpRequiredCode)}}}}
			responses["400"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
				ownerErrorBodyOpenAPI("invalid-request"),
				closedOpenAPIObject([]string{"error"}, map[string]any{"error": map[string]any{"enum": []string{"custom-role-invalid-name", "custom-role-invalid-permissions"}}}),
			}}}}
			responses["409"] = roleError("Role in use, stale revision, retired role, name in use or role limit", "custom-role-in-use", "custom-role-stale", "custom-role-retired", "custom-role-name-in-use", "custom-role-limit")
		}
		if existing {
			responses["404"] = roleError("No custom role with that ID", "custom-role-not-found")
		}
		return op
	}
	paths[customRolesPath] = map[string]any{
		"get":  operation("List live custom roles, usage, grantable capabilities and their prerequisites for an OIDC Owner or Admin", "200", catalogue, nil, false),
		"post": operation("Create a custom role after identity-provider confirmation", "201", version, closedOpenAPIObject([]string{"name", "capabilities"}, map[string]any{"name": name, "capabilities": selected}), false),
	}
	paths[customRoleRevisePath] = map[string]any{"post": operation("Revise a role at the expected revision; permissions cannot change while the role is in use", "200", version, closedOpenAPIObject([]string{"name", "capabilities", "expectedRevision"}, map[string]any{"name": name, "capabilities": selected, "expectedRevision": revision}), true)}
	paths[customRoleRetirePath] = map[string]any{"post": operation("Retire an unused role at the expected revision", "200", version, closedOpenAPIObject([]string{"expectedRevision"}, map[string]any{"expectedRevision": revision}), true)}
}
