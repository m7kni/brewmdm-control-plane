package httpapi

func addIntuneSettingsOpenAPI(paths map[string]any, security, readParameters []map[string]any, failure func(string) map[string]any) {
	uuid := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	seconds := map[string]any{"type": "integer", "description": "Sync interval in whole seconds."}
	view := closedOpenAPIObject([]string{"state", "providerId", "connectionId", "tenantId", "clientId", "cadenceSeconds", "lastSuccessfulAt", "failureClass"}, map[string]any{
		"state":      map[string]any{"type": "string", "enum": []string{"disconnected", "restart-required", "awaiting-sync", "current", "stale", "failed"}},
		"providerId": uuid, "connectionId": uuid, "tenantId": uuid, "clientId": uuid, "cadenceSeconds": seconds,
		"lastSuccessfulAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"failureClass":     map[string]any{"type": []string{"string", "null"}},
	})
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	responses := func() map[string]any {
		return map[string]any{
			"200": map[string]any{"description": "Saved connection and latest status, without credential material", "content": content(view)},
			"400": failure("Invalid request"), "401": failure("Unauthorized"), "403": failure("Forbidden"), "503": failure("Connection status unavailable"),
		}
	}
	requestUUID := map[string]any{"type": "string", "format": "uuid"}
	save := closedOpenAPIObject([]string{"tenantId", "clientId", "clientSecret", "cadenceSeconds"}, map[string]any{
		"expectedConnectionId": uuid,
		"tenantId":             requestUUID,
		"clientId":             requestUUID,
		"clientSecret":         map[string]any{"type": "string", "format": "password", "writeOnly": true},
		"cadenceSeconds":       seconds,
		"disconnect":           map[string]any{"type": []string{"boolean", "null"}, "enum": []any{false, nil}},
	})
	save["title"] = "Connect or replace credentials"
	disconnect := closedOpenAPIObject([]string{"disconnect", "expectedConnectionId"}, map[string]any{
		"disconnect":           map[string]any{"type": "boolean", "const": true},
		"expectedConnectionId": requestUUID,
	})
	disconnect["title"] = "Disconnect"
	mutation := map[string]any{"oneOf": []map[string]any{save, disconnect}}

	putResponses := responses()
	putResponses["409"] = failure("The saved connection changed; reload before trying again")
	paths["/api/v1/settings/intune"] = map[string]any{
		"get": map[string]any{
			"summary": "Read the read-only Intune connection", "description": "Requires governance.read. An unavailable status is not a confirmed disconnect.",
			"security": security, "parameters": readParameters, "responses": responses(),
		},
		"put": map[string]any{
			"summary":     "Connect, replace credentials or disconnect Intune",
			"description": "An Owner or Admin with in-session step-up, or an issuer's agent credential. If no connection is saved, omit expectedConnectionId or send null. To replace credentials or disconnect, supply the current connectionId as expectedConnectionId. Restart after a save; disconnect stops new reads immediately.",
			"security":    security,
			"parameters":  append(append([]map[string]any{}, readParameters...), map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}}),
			"requestBody": map[string]any{"required": true, "content": content(mutation)},
			"responses":   putResponses,
		},
	}
}
