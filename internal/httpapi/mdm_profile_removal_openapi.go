package httpapi

func addMDMProfileRemovalOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	identifier := map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "description": "Non-empty valid UTF-8 profile identifier, at most 1024 encoded bytes."}
	canonicalID := map[string]any{"type": "string", "format": "uuid"}
	request := closedOpenAPIObject([]string{"enrolmentId", "payloadIdentifier"}, map[string]any{
		"enrolmentId": canonicalID, "payloadIdentifier": identifier,
	})
	schemas["MDMProfileRemovalRequest"] = request
	// A direct removal queues a command immediately. A layer-owned removal
	// instead retracts the assignment for evaluation, without a command UUID.
	fields := map[string]any{
		"enrolmentId": canonicalID, "payloadIdentifier": identifier,
		"requestedAt": map[string]any{"type": "string", "format": "date-time"},
	}
	directFields := make(map[string]any, len(fields)+2)
	layerFields := make(map[string]any, len(fields)+4)
	for name, value := range fields {
		directFields[name] = value
		layerFields[name] = value
	}
	directFields["commandUuid"] = canonicalID
	directFields["state"] = map[string]any{"const": "queued"}
	layerFields["commandUuid"] = map[string]any{"const": ""}
	layerFields["state"] = map[string]any{"const": "evaluation_pending"}
	layerFields["layerAssignmentId"] = canonicalID
	layerFields["layerRevision"] = map[string]any{"type": "integer", "minimum": 1}
	removal := map[string]any{"oneOf": []any{
		closedOpenAPIObject([]string{"enrolmentId", "payloadIdentifier", "commandUuid", "requestedAt", "state"}, directFields),
		closedOpenAPIObject([]string{"enrolmentId", "payloadIdentifier", "commandUuid", "requestedAt", "state", "layerAssignmentId", "layerRevision"}, layerFields),
	}}
	schemas["MDMProfileRemovalResponse"] = closedOpenAPIObject([]string{"removal"}, map[string]any{"removal": removal})
	operation := map[string]any{
		"summary":     "Queue removal of a configuration profile",
		"description": "Removing a BrewMDM-assigned profile requires operations.create authority. Removing an ordinary unassigned profile requires native Owner or Admin authority; neither needs step-up. This route refuses the exact BrewMDM management profile identifier. Use RemoveManagement on the enrolment's remote-operations route to remove the management profile. Authority is revalidated inside the write transaction. The target must allow installation/removal. A direct removal queues a command; an ordinary layer retraction is recorded for evaluation, with no command queued yet. A group-published layer cannot be retracted directly: a 409 directs the caller to the owning publication. Device completion is reported on the MDM command channel.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie."},
			{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeyMinimumSchema()},
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMProfileRemovalRequest"}}}},
		"responses": map[string]any{
			"202": map[string]any{"description": "Removal queued", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMProfileRemovalResponse"}}}},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"409": map[string]any{"description": "Target unavailable or idempotency conflict"},
			"503": map[string]any{"description": "Dependency unavailable"},
		},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
	paths["/api/v1/mdm/profiles/removals"] = map[string]any{"post": operation}
}
