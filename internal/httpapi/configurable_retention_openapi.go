package httpapi

func addConfigurableRetentionOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	_, schemas := openAPIComponents(document)
	item := closedOpenAPIObject([]string{"class", "displayName", "retentionDays", "minimumDays", "maximumDays", "auditFloorDays", "unboundedAllowed"}, map[string]any{
		"class":            map[string]any{"type": "string", "enum": []string{"raw-inventory-evidence", "command-output", "normalized-inventory-history", "audit-events", "transient-auth-device-state", "operation-delivery-attempts", "operations", "command-analytics", "endpoint-log-diagnostic", "endpoint-log-audit"}},
		"displayName":      map[string]any{"type": "string"},
		"retentionDays":    map[string]any{"type": []string{"integer", "null"}, "minimum": 1},
		"minimumDays":      map[string]any{"type": "integer", "minimum": 1},
		"maximumDays":      map[string]any{"type": "integer", "minimum": 1},
		"auditFloorDays":   map[string]any{"type": "integer", "minimum": 0},
		"unboundedAllowed": map[string]any{"type": "boolean"},
	})
	schemas["StatedRetentionPolicyV1"] = closedOpenAPIObject([]string{"revision", "items", "updatedAt"}, map[string]any{
		"revision":  map[string]any{"type": "integer", "minimum": 1},
		"items":     map[string]any{"type": "array", "minItems": 10, "maxItems": 10, "items": item},
		"updatedAt": map[string]any{"type": "string", "format": "date-time"},
	})
	response := closedOpenAPIObject([]string{"policy"}, map[string]any{
		"policy": map[string]any{"$ref": "#/components/schemas/StatedRetentionPolicyV1"},
	})
	readResponse := closedOpenAPIObject([]string{"policy", "writeAvailable"}, map[string]any{
		"policy": map[string]any{"$ref": "#/components/schemas/StatedRetentionPolicyV1"},
		"writeAvailable": map[string]any{"type": "boolean",
			"description": "Whether the current browser session meets the authority rule shared by retention policy writes at read time. Writes independently recheck authority."},
	})
	mutation := closedOpenAPIObject([]string{"expectedRevision", "reason", "confirmShortening", "changes"}, map[string]any{
		"expectedRevision":  map[string]any{"type": "integer", "minimum": 1},
		"reason":            map[string]any{"type": "string", "minLength": 8, "maxLength": 500},
		"confirmShortening": map[string]any{"type": "boolean"},
		"changes": map[string]any{
			"type":                 "object",
			"minProperties":        1,
			"propertyNames":        map[string]any{"enum": []string{"raw-inventory-evidence", "command-output", "normalized-inventory-history", "audit-events", "transient-auth-device-state", "operation-delivery-attempts", "operations", "command-analytics", "endpoint-log-diagnostic", "endpoint-log-audit"}},
			"additionalProperties": map[string]any{"type": []string{"integer", "null"}, "minimum": 1},
		},
	})
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"}
	fetchSite := map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}
	fetchMode := map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}
	readParameters := []map[string]any{csrf, fetchSite, fetchMode}
	updateParameters := append(append([]map[string]any{}, readParameters...),
		map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
		map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
	)
	paths["/api/v1/governance/retention-policy"] = map[string]any{
		"get": map[string]any{
			"summary":    "Read the effective stated retention policy",
			"security":   security,
			"parameters": readParameters,
			"responses": map[string]any{
				"200": map[string]any{"description": "Effective per-data-class policy and retention write availability", "content": map[string]any{"application/json": map[string]any{"schema": readResponse}}},
				"400": map[string]any{"description": "Invalid browser request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service unavailable"},
			},
		},
		"put": map[string]any{
			"summary":     "Replace selected retention windows with an audited revision",
			"description": "Requires an active browser session with governance mutation capability bound to a passkey credential; no passkey step-up is needed. An Owner must use a native Owner credential; an OIDC session is not accepted.",
			"security":    security,
			"parameters":  updateParameters,
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": mutation}}},
			"responses": map[string]any{
				"200": map[string]any{"description": "Updated policy", "content": map[string]any{"application/json": map[string]any{"schema": response}}},
				"400": map[string]any{"description": "Invalid bounds or request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Session does not meet the retention write authority rule"}, "409": map[string]any{"description": "Revision conflict or unconfirmed shortening"}, "503": map[string]any{"description": "Service unavailable"},
			},
		},
	}
}
