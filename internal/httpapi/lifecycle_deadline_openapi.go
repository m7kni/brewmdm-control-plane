package httpapi

// addLifecycleDeadlineOpenAPI is a task-local contribution. The integration
// pass calls it only when the corresponding route configuration is mounted.
func addLifecycleDeadlineOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	device := closedOpenAPIObject([]string{"id", "name", "architecture"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string", "minLength": 1}, "architecture": map[string]any{"type": "string"},
	})
	packageItem := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{
		"kind": map[string]any{"const": "cask"}, "identity": map[string]any{"type": "string", "minLength": 1},
	})
	deadline := closedOpenAPIObject([]string{"id", "title", "deadlineMonth", "status", "summary", "affectedDevices", "unknownDevices", "affectedPackages", "unknownPackages", "truncated"}, map[string]any{
		"id": map[string]any{"type": "string", "enum": []string{"macos-x86_64-tier-3", "macos-x86_64-removal", "unsigned-cask-removal"}}, "title": map[string]any{"type": "string", "minLength": 1}, "deadlineMonth": map[string]any{"type": "string", "pattern": "^[0-9]{4}-(0[1-9]|1[0-2])$"}, "status": map[string]any{"type": "string", "enum": []string{"supported", "unknown"}}, "summary": map[string]any{"type": "string", "minLength": 1},
		"affectedDevices": map[string]any{"type": "array", "items": device}, "unknownDevices": map[string]any{"type": "array", "items": device}, "affectedPackages": map[string]any{"type": "array", "items": packageItem}, "unknownPackages": map[string]any{"type": "array", "items": packageItem}, "truncated": map[string]any{"type": "boolean"},
	})
	prefixState := map[string]any{"type": "string", "enum": []string{"present", "absent", "undetermined"}}
	prefixObservation := closedOpenAPIObject([]string{"observationId", "collectedAt", "acceptedAt", "freshness"}, map[string]any{
		"observationId": map[string]any{"type": "string", "format": "uuid"}, "collectedAt": map[string]any{"type": "string", "format": "date-time"}, "acceptedAt": map[string]any{"type": "string", "format": "date-time"},
		"freshness":                  map[string]any{"type": "string", "enum": []string{"current", "stale", "future"}},
		"homebrewPrefixObservations": closedOpenAPIObject([]string{"optHomebrew", "usrLocal"}, map[string]any{"optHomebrew": prefixState, "usrLocal": prefixState}),
	})
	prefixDevice := closedOpenAPIObject([]string{"id", "name", "observation"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string", "minLength": 1},
		"observation": map[string]any{"oneOf": []map[string]any{prefixObservation, {"type": "null"}}},
	})
	// "supported" is the classifier's capability, not a fleet-wide clean result.
	prefixDrift := closedOpenAPIObject([]string{"status", "summary", "evaluatedAt", "staleCutoff", "policyRevision", "affectedDevices", "unknownDevices", "truncated"}, map[string]any{
		"status": map[string]any{"const": "supported"}, "summary": map[string]any{"type": "string", "minLength": 1},
		"evaluatedAt": map[string]any{"type": "string", "format": "date-time"}, "staleCutoff": map[string]any{"type": "string", "format": "date-time"},
		"policyRevision":  map[string]any{"type": "integer", "minimum": 1, "maximum": 9007199254740991},
		"affectedDevices": map[string]any{"type": "array", "items": prefixDevice}, "unknownDevices": map[string]any{"type": "array", "items": prefixDevice}, "truncated": map[string]any{"type": "boolean"},
	})
	schemas["HomebrewLifecycleDeadlineReportV1"] = closedOpenAPIObject([]string{"deadlines", "prefixDrift"}, map[string]any{"deadlines": map[string]any{"type": "array", "minItems": 3, "maxItems": 3, "items": deadline}, "prefixDrift": prefixDrift})
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	paths["/api/v1/inventory/homebrew/lifecycle-deadlines"] = map[string]any{"get": map[string]any{
		"summary": "Read current Homebrew lifecycle deadline exposure and unknown evidence", "security": security,
		"parameters": []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}},
		"responses":  map[string]any{"200": map[string]any{"description": "Lifecycle deadline report", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/HomebrewLifecycleDeadlineReportV1"}}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
