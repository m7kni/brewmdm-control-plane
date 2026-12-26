package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/access"

func accessVersionSchema() map[string]any {
	return map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
}

func accessScopeSchema() map[string]any {
	return map[string]any{"oneOf": []any{
		closedOpenAPIObject([]string{"kind"}, map[string]any{"kind": map[string]any{"const": "fleet"}}),
		closedOpenAPIObject([]string{"kind", "deviceGroupIds"}, map[string]any{"kind": map[string]any{"const": "groups"}, "deviceGroupIds": map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "format": "uuid"}}}),
	}}
}

// The identity selector is present only on creation. Projections, not requests,
// carry server-assigned IDs and the source of the grant.
func accessChoiceSchema(projection, preassign bool) map[string]any {
	roles := []string{"admin", "operator", "auditor"}
	selectors := []string{""}
	if preassign {
		selectors = []string{"subject", "email"}
	} else {
		roles = append(roles, "owner")
	}
	var variants []any
	for _, selector := range selectors {
		for _, key := range []string{"role", "customRoleId"} {
			props := map[string]any{"scope": accessScopeSchema()}
			if key == "role" {
				props[key] = map[string]any{"type": "string", "enum": roles}
			} else {
				props[key] = map[string]any{"type": "string", "format": "uuid"}
			}
			required := []string{key, "scope"}
			if projection {
				props["source"] = map[string]any{"type": []string{"string", "null"}}
				props["id"] = map[string]any{"type": "string", "format": "uuid"}
				required = append(required, "id", "source")
			}
			if selector != "" {
				required = append(required, selector)
				if selector == "subject" {
					props[selector] = map[string]any{"type": "string", "minLength": 1, "maxLength": 255}
				} else {
					props[selector] = map[string]any{"type": "string", "format": "email"}
				}
			}
			variants = append(variants, closedOpenAPIObject(required, props))
		}
	}
	return map[string]any{"oneOf": variants}
}

func accessAssignmentsSchema() map[string]any {
	return map[string]any{"type": "array", "items": accessChoiceSchema(true, false)}
}

func addAccessLifecycleOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	userID := map[string]any{"type": "string", "format": "uuid"}
	parameters := []map[string]any{
		{"name": "userId", "in": "path", "required": true, "schema": userID},
		{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
	}
	mutation := func(description string, body, result map[string]any, status string) map[string]any {
		op := waveSixBrowserOperation(description, body, result, status)
		op["parameters"] = parameters
		addOpenAPIErrorSchemas(op, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "access-lifecycle-conflict", "503": "unavailable"})
		return op
	}
	set := closedOpenAPIObject([]string{"expectedVersion", "assignments"}, map[string]any{"expectedVersion": accessVersionSchema(), "assignments": map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "items": accessChoiceSchema(false, false)}})
	projection := closedOpenAPIObject([]string{"version", "assignments"}, map[string]any{"version": accessVersionSchema(), "assignments": accessAssignmentsSchema()})
	paths["/api/v1/access/users/{userId}/assignments"] = map[string]any{"put": mutation("Replace all local assignments using the current person version. Each preset or custom role may occur once with its own scope. Owner and Admin require fleet access. Only Owners may grant Owner or change another Owner. Requires fresh confirmation or an eligible agent credential.", set, projection, "200")}
	action := closedOpenAPIObject([]string{"action"}, map[string]any{"action": map[string]any{"enum": []string{"disable", "reinstate", "remove"}}})
	paths["/api/v1/access/users/{userId}/lifecycle"] = map[string]any{"post": mutation("Disable, reinstate or remove a person with fresh confirmation or an eligible agent credential.", action, nil, "204")}
	name := closedOpenAPIObject([]string{"displayName"}, map[string]any{"displayName": map[string]any{"type": []string{"string", "null"}, "maxLength": 200}})
	paths["/api/v1/access/users/{userId}/display-name"] = map[string]any{"put": mutation("An Owner or Admin can set a native account name. Only an Owner may edit another Owner. Null clears the name. Directory-managed accounts are refused.", name, nil, "204")}
	collection, _ := paths["/api/v1/access/users"].(map[string]any)
	if collection == nil {
		collection = map[string]any{}
		paths["/api/v1/access/users"] = collection
	}
	result := closedOpenAPIObject([]string{"userId", "role", "customRoleId", "roleSource"}, map[string]any{"userId": userID, "role": map[string]any{"enum": []any{"admin", "operator", "auditor", nil}}, "customRoleId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}, "roleSource": map[string]any{"const": "local"}})
	preassign := mutation("Preassign one role and scope by exact subject or verified email on the active provider. Requires fresh confirmation or an eligible agent credential. Owners and Admins may preassign Admin, Operator, Auditor or custom roles. An identical live assignment returns the existing user.", accessChoiceSchema(false, true), result, "201")
	preassign["parameters"] = parameters[1:]
	preassign["responses"].(map[string]any)["200"] = map[string]any{"description": "Identical live assignment already existed", "content": responseContent("application/json", result)}
	collection["post"] = preassign
	gain := dtoSchema[access.UserGain]()
	gainFields := gain["properties"].(map[string]any)
	gainFields["userId"] = userID
	gainFields["assignments"] = accessAssignmentsSchema()
	release := wireObject(map[string]any{"release": map[string]any{"type": "string"}, "recordedAt": map[string]any{"type": "string", "format": "date-time"}, "gains": map[string]any{"type": "array", "items": gain}})
	gains := waveSixBrowserOperation("Owners and Admins can read recorded access gains. Reading never applies changes.", nil, wireObject(map[string]any{"releases": map[string]any{"type": "array", "items": release}}), "200")
	gains["parameters"] = parameters[2:]
	delete(gains["responses"].(map[string]any), "409")
	paths["/api/v1/access/release-gains"] = map[string]any{"get": gains}
}
