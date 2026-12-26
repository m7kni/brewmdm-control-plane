package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/authz"

func addWaveFiveReadOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	nullableString := map[string]any{"type": []string{"string", "null"}}
	read := func(description, schema string, queryParameters ...map[string]any) map[string]any {
		parameters := []map[string]any{
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			{"name": "Origin", "in": "header", "required": false, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		}
		parameters = append(parameters, queryParameters...)
		return map[string]any{
			"description": description,
			"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
			"parameters":  parameters,
			"responses": map[string]any{
				"200": map[string]any{"description": "Success", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": ref(schema)}}},
				"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"},
				"403": map[string]any{"description": "Forbidden"}, "405": map[string]any{"description": "Method not allowed"},
				"503": map[string]any{"description": "Unavailable"},
			},
		}
	}
	query := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": false, "schema": schema}
	}
	cursor := query("cursor", map[string]any{"type": "string"})
	direction := query("direction", map[string]any{"type": "string", "enum": []string{"asc", "desc"}})
	role := query("role", map[string]any{"type": "string", "enum": []string{"owner", "admin", "operator", "auditor"}})
	search := query("search", map[string]any{"type": "string"})
	policySection := closedOpenAPIObject([]string{"admission", "allowed", "required", "prohibited"}, map[string]any{
		"admission": map[string]any{"type": "string", "enum": []string{"open", "allowlist"}},
		"allowed":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "required": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "prohibited": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
	})
	schemas["PolicyValueChangeV1"] = closedOpenAPIObject([]string{"from", "to"}, map[string]any{"from": map[string]any{"type": "string"}, "to": map[string]any{"type": "string"}})
	schemas["PolicySetChangeV1"] = closedOpenAPIObject([]string{"added", "removed"}, map[string]any{
		"added": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "removed": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
	})
	policySectionChanges := closedOpenAPIObject([]string{"admission", "allowed", "required", "prohibited"}, map[string]any{
		"admission": map[string]any{"oneOf": []any{ref("PolicyValueChangeV1"), map[string]any{"type": "null"}}},
		"allowed":   ref("PolicySetChangeV1"), "required": ref("PolicySetChangeV1"), "prohibited": ref("PolicySetChangeV1"),
	})
	schemas["PolicyChangesV1"] = closedOpenAPIObject([]string{"formulae", "casks"}, map[string]any{"formulae": policySectionChanges, "casks": policySectionChanges})
	schemas["PolicyRevisionV1"] = closedOpenAPIObject([]string{"id", "revision", "activatedAt", "activatedByOwnerUserId", "formulae", "casks", "comparedToRevision", "changes"}, map[string]any{
		"id": nullableString, "revision": map[string]any{"type": "integer", "minimum": 0}, "activatedAt": nullableString,
		"activatedByOwnerUserId": nullableString, "formulae": policySection, "casks": policySection,
		"comparedToRevision": map[string]any{"type": "integer", "minimum": 0}, "changes": ref("PolicyChangesV1"),
	})
	schemas["PolicyRevisionPageV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("PolicyRevisionV1")}, "nextCursor": nullableString})
	protectionReasons := map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "enum": []string{"last-active-owner", "last-native-owner", "emergency-owner"}}}
	decision := closedOpenAPIObject([]string{"allowed", "reasons"}, map[string]any{
		"allowed": map[string]any{"type": "boolean"},
		"reasons": map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "enum": []string{"self", "protected-role", "last-active-owner", "last-native-owner", "invalid-state", "no-retained-authority", "emergency-owner", "removed"}}},
	})
	decision["oneOf"] = []any{
		map[string]any{"properties": map[string]any{"allowed": map[string]any{"const": true}, "reasons": map[string]any{"maxItems": 0}}},
		map[string]any{"properties": map[string]any{"allowed": map[string]any{"const": false}, "reasons": map[string]any{"minItems": 1}}},
	}
	lifecycle := closedOpenAPIObject([]string{"changeRoleOptions", "disable", "remove", "reinstate"}, map[string]any{
		"changeRoleOptions": map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"enum": []string{"owner", "admin", "operator", "auditor"}}},
		"disable":           decision, "remove": decision, "reinstate": decision,
	})
	ssoProfile := closedOpenAPIObject([]string{"name", "email", "recordedAt"}, map[string]any{
		"name": nullableString, "email": nullableString, "recordedAt": map[string]any{"type": "string", "format": "date-time"},
	})
	scopeGroup := closedOpenAPIObject([]string{"id", "name"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string", "minLength": 1},
	})
	schemas["AccessUserV1"] = closedOpenAPIObject([]string{"id", "displayName", "email", "ssoProfile", "signInMethods", "lastSignInAt", "lastSignInMethod", "protectedOwner", "ownerProtectionReasons", "lifecycle", "assignments", "version", "role", "roleSource", "directoryManaged", "customRoleId", "customRoleName", "removedAt", "state", "createdAt", "disabledAt"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "displayName": nullableString, "email": nullableString,
		"pendingEmail": map[string]any{"type": "string", "description": "Pending preassignment address shown to browser sessions; not a contact or credential."},
		"assignments":  accessAssignmentsSchema(), "version": accessVersionSchema(),
		"directoryUsername": map[string]any{"type": "string", "description": "SCIM username returned only for the browser directory picker."},
		"ssoProfile":        map[string]any{"oneOf": []any{ssoProfile, map[string]any{"type": "null"}}},
		"signInMethods":     map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"enum": []string{"passkey", "development", "email", "sso"}}}, "lastSignInAt": nullableString,
		"lastSignInMethod": map[string]any{"enum": []any{"passkey", "development", "email", "sso", nil}},
		"protectedOwner":   map[string]any{"type": "boolean"}, "ownerProtectionReasons": protectionReasons, "lifecycle": lifecycle,
		"deviceGroupScope": map[string]any{
			"type":        "array",
			"items":       scopeGroup,
			"description": "Present when the person's role assignment is scoped to device groups (#2927). Absent when fleet-wide; empty when every assigned scope group has been deleted.",
		},
		"deviceGroupScopeEditable": map[string]any{
			"type":        "boolean",
			"const":       true,
			"description": "Present and true when the caller may edit this person's device-group scope (matching the role-change ceiling on an active local account below Admin).",
		},
		"role": map[string]any{"enum": []any{"owner", "admin", "operator", "auditor", "custom", nil}}, "state": map[string]any{"enum": []string{"active", "disabled"}},
		"roleSource": map[string]any{"enum": []any{"local", "scim", "jit", "emergency", nil}}, "directoryManaged": map[string]any{"type": "boolean"}, "customRoleId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		"customRoleName": nullableString, "removedAt": nullableString, "createdAt": map[string]any{"type": "string", "format": "date-time"}, "disabledAt": nullableString,
	})
	schemas["AccessUserV1"].(map[string]any)["oneOf"] = []any{
		map[string]any{"properties": map[string]any{
			"protectedOwner": map[string]any{"const": true}, "ownerProtectionReasons": map[string]any{"minItems": 1},
			"role": map[string]any{"const": "owner"}, "state": map[string]any{"const": "active"},
			"lifecycle": map[string]any{"properties": map[string]any{"changeRoleOptions": map[string]any{"maxItems": 0}, "disable": map[string]any{"properties": map[string]any{"allowed": map[string]any{"const": false}}}, "remove": map[string]any{"properties": map[string]any{"allowed": map[string]any{"const": false}}}}},
		}},
		map[string]any{"properties": map[string]any{"protectedOwner": map[string]any{"const": false}, "ownerProtectionReasons": map[string]any{"maxItems": 0}}},
	}
	capabilityValues := make([]string, 0)
	for _, roleValue := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
		for _, capability := range authz.Capabilities(roleValue) {
			value := string(capability)
			found := false
			for _, existing := range capabilityValues {
				if existing == value {
					found = true
					break
				}
			}
			if !found {
				capabilityValues = append(capabilityValues, value)
			}
		}
	}
	schemas["AccessRoleCapabilitiesV1"] = closedOpenAPIObject([]string{"role", "capabilities"}, map[string]any{
		"role":         map[string]any{"enum": []string{"owner", "admin", "operator", "auditor"}},
		"capabilities": map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "enum": capabilityValues}},
	})
	schemas["AccessUserPageV1"] = closedOpenAPIObject([]string{"items", "nextCursor", "roleCapabilities"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("AccessUserV1")}, "nextCursor": nullableString, "roleCapabilities": map[string]any{"type": "array", "items": ref("AccessRoleCapabilitiesV1")}})
	schemas["AccessCustomRoleV1"] = closedOpenAPIObject([]string{"id", "name", "revision", "capabilities", "assignableByMe"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"}, "revision": map[string]any{"type": "integer", "minimum": 1},
		"capabilities":   map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string"}},
		"assignableByMe": map[string]any{"type": "boolean", "description": "True when the caller is a browser session holding access.mutate and every capability the role grants."},
	})
	schemas["AccessCustomRoleListV1"] = closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("AccessCustomRoleV1")}})
	paths["/api/v1/policy/revisions"] = map[string]any{"get": read("List activated policy revisions", "PolicyRevisionPageV1",
		cursor,
		query("formulaeAdmission", map[string]any{"type": "string", "enum": []string{"open", "allowlist"}}),
		query("casksAdmission", map[string]any{"type": "string", "enum": []string{"open", "allowlist"}}),
		search,
		query("sort", map[string]any{"type": "string", "enum": []string{"revision", "activatedAt"}}), direction,
	)}
	policyRevision := read("Read one activated policy revision", "PolicyRevisionV1")
	policyRevision["parameters"] = append(policyRevision["parameters"].([]map[string]any), map[string]any{
		"name": "revision", "in": "path", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1},
	})
	policyRevision["responses"].(map[string]any)["404"] = map[string]any{"description": "Not found"}
	addOpenAPIErrorSchemas(policyRevision, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})
	paths["/api/v1/policy/revisions/{revision}"] = map[string]any{"get": policyRevision}
	paths["/api/v1/access/users"] = map[string]any{"get": read("List user lifecycle metadata", "AccessUserPageV1",
		cursor, role, query("state", map[string]any{"type": "string", "enum": []string{"active", "disabled"}}), search,
		query("directory", map[string]any{"type": "string", "const": "active", "description": "Active SCIM accounts; not available to a named read scope. Search matches name or directory username."}),
		query("sort", map[string]any{"type": "string", "enum": []string{"createdAt"}}), direction,
	)}
	paths["/api/v1/access/roles"] = map[string]any{"get": read("List live custom roles", "AccessCustomRoleListV1")}
}
