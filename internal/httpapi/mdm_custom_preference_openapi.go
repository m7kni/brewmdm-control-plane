package httpapi

// addMDMCustomPreferenceOpenAPI documents the authoring route for third-party
// managed preference domains. It reuses the raw-upload delivery DTO because the
// bytes travel the same intent path.
func addMDMCustomPreferenceOpenAPI(document map[string]any) {
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	schemas["MDMCustomPreferenceSaveRequest"] = closedOpenAPIObject([]string{"enrolmentId", "displayName", "profileIdentifier", "domain", "values"}, map[string]any{
		"enrolmentId":       map[string]any{"type": "string", "format": "uuid"},
		"displayName":       map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
		"profileIdentifier": map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
		"domain":            map[string]any{"type": "string", "description": "Reverse-DNS preference domain outside com.apple. It becomes the payload type."},
		"values":            map[string]any{"type": "object", "minProperties": 1, "description": "Typed preference dictionary. Strings, booleans, arrays and objects map to their property-list namesakes. Only a string explicitly annotated by valueTypes changes type. A number without fraction or exponent is an integer, any other a real. null is refused. Depth, key, item and size bounds come from custompref-limits.v1.json."},
		"valueTypes": map[string]any{
			"type": "object", "minProperties": 1,
			"propertyNames":        map[string]any{"pattern": `^/(?:[^~]|~[01])*$`},
			"additionalProperties": map[string]any{"type": "string", "enum": []string{"date", "data"}},
			"description":          "Optional type annotations keyed by RFC 6901 JSON Pointer into values. Each entry must address an existing string leaf; escape tilde as ~0 and slash as ~1 in dictionary keys, and use canonical zero-based indexes for arrays. date uses canonical RFC 3339 UTC whole seconds and data uses canonical padded standard base64; an empty string is explicit empty data. Omit this property when there are no annotations. Combined input and the compiled profile must fit the existing custom preference limits.",
		},
	})
	schemas["MDMCustomPreferenceSaveResponse"] = closedOpenAPIObject([]string{"domain", "assignment"}, map[string]any{
		"domain": map[string]any{"type": "string"}, "assignment": map[string]any{"$ref": "#/components/schemas/MDMProfileDelivery"},
	})
	schemas["MDMCustomPreferenceAppleDomainRefusal"] = closedOpenAPIObject([]string{"error", "cause", "parameter", "generatedType"}, map[string]any{
		"error": map[string]any{"const": "invalid-request"}, "cause": map[string]any{"const": "apple-domain"},
		"parameter":     map[string]any{"const": "domain"},
		"generatedType": map[string]any{"type": "boolean", "description": "True when Apple's generated schema has a payload type with exactly this name; author that type instead."},
		"retryable":     map[string]any{"const": false}, "requestId": map[string]any{"type": "string"},
	})
	paths := document["paths"].(map[string]any)
	paths["/api/v1/mdm/profile-editors/custom-preferences"] = map[string]any{"post": map[string]any{
		"summary":     "Author a third-party managed preference domain and persist its route intent",
		"description": "Requires a fleet-wide Owner or Admin session holding operations.create and software.manage (never a delegated custom role) revalidated inside one locked transaction. The server validates the domain and typed dictionary, serialises an unsigned profile with one payload typed by the domain and queues it through the profile intent route, which selects the imperative or declarative legacy-profile route. macOS targets only. The App Auto-Patch and patcher domains are refused with 400 (reserved-patcher-domain): use the App Auto-Patch settings instead. Acceptance does not establish device effect.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()},
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMCustomPreferenceSaveRequest"}}}},
		"responses": map[string]any{
			"202": pppcJSONResponse("Profile intent persisted, device effect not established", "MDMCustomPreferenceSaveResponse"),
			"400": map[string]any{"description": "Invalid request, or a refused Apple or patcher domain", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
				{"$ref": "#/components/schemas/MDMCustomPreferenceAppleDomainRefusal"},
				{"$ref": "#/components/schemas/MDMReservedPatcherDomainRefusal"},
				{"$ref": "#/components/schemas/MDMProfileUploadFailure"},
			}}}}},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"409": map[string]any{"description": "Identity or idempotency conflict"},
			"503": map[string]any{"description": "Dependency unavailable"},
		},
	}}
}
