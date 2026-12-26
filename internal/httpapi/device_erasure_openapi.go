package httpapi

func addDeviceErasureOpenAPI(document map[string]any) {
	if document == nil {
		return
	}
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	components, ok := document["components"].(map[string]any)
	if !ok {
		components = map[string]any{}
		document["components"] = components
	}
	securitySchemes, ok := components["securitySchemes"].(map[string]any)
	if !ok {
		securitySchemes = map[string]any{}
		components["securitySchemes"] = securitySchemes
	}
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	securitySchemes["AgentCredentialBearer"] = map[string]any{"type": "http", "scheme": "bearer"}

	requestSchema := closedOpenAPIObject([]string{"confirmDeviceName"}, map[string]any{
		"confirmDeviceName": map[string]any{
			"type":        "string",
			"minLength":   1,
			"description": "Must exactly match the stored device name; never selects the target.",
		},
	})
	responseSchema := closedOpenAPIObject([]string{"deviceId", "erasedByUserId", "erasedAt"}, map[string]any{
		"deviceId":       map[string]any{"type": "string", "format": "uuid"},
		"erasedByUserId": map[string]any{"type": "string", "format": "uuid"},
		"erasedAt":       map[string]any{"type": "string", "format": "date-time"},
	})
	operation := map[string]any{
		"summary": "Erase collected data for one retired or revoked device",
		"description": "Permanently deletes one revoked device record and its collected device-scoped data (inventory, facts, analytics, logs, notes, details, command and operation history, keys and sessions) in one transaction, appending one device.erased audit event while preserving prior audit events and raw audit exports. " +
			"Browser requests require a built-in Owner or Admin session with fresh identity-provider step-up proof (returns 403 step-up-required when only the confirmation window has elapsed), paired session and CSRF cookies, an exact matching X-CSRF-Token header and canonical same-origin JSON. " +
			"Bearer requests require an agent:operations credential whose issuer is currently a built-in Owner or Admin. Omit browser authentication and transport headers for these requests. Both modes require confirmDeviceName to equal the stored device name and reject Content-Encoding and Idempotency-Key. Refuses without mutation when the device still holds active authority, when pre-authorised enrolment recovery still names it, when MDM still manages it, when a Brewfile targets it, or when unfinished work still references it. A repeat returns 404.",
		"security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}, {"AgentCredentialBearer": []string{}}},
		"parameters": []map[string]any{
			{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			{"name": "X-CSRF-Token", "in": "header", "x-required-with-browser-session": true, "schema": map[string]any{"type": "string"}, "description": "Required for browser requests; must exactly match the paired CSRF cookie"},
			{"name": "Origin", "in": "header", "x-required-with-browser-session": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Required for browser requests; must exactly equal the configured canonical origin"},
			{"name": "Sec-Fetch-Site", "in": "header", "x-required-with-browser-session": true, "schema": map[string]any{"const": "same-origin"}, "description": "Required for browser requests"},
			{"name": "Sec-Fetch-Mode", "in": "header", "x-required-with-browser-session": true, "schema": map[string]any{"const": "cors"}, "description": "Required for browser requests"},
		},
		"requestBody": map[string]any{
			"required": true,
			"content":  map[string]any{"application/json": map[string]any{"schema": requestSchema}},
		},
		"responses": map[string]any{
			"200": map[string]any{"description": "Device data erased", "content": map[string]any{"application/json": map[string]any{"schema": responseSchema}}},
			"400": map[string]any{"description": "Invalid request, disallowed header or missing confirmation name"},
			"401": map[string]any{"description": "Invalid browser session, CSRF or bearer credential"},
			"403": map[string]any{"description": "Insufficient authority; returns step-up-required when only the browser confirmation window has elapsed"},
			"404": map[string]any{"description": "Device not found or already erased"},
			"405": map[string]any{"description": "Method Not Allowed"},
			"409": map[string]any{"description": "Device still active, typed confirmation mismatch, pre-authorised enrolment recovery still open, or blocking references remain"},
			"429": map[string]any{"description": "Bearer credential rate limit exceeded"},
			"503": map[string]any{"description": "Service Unavailable"},
		},
	}
	paths[deviceErasurePath] = map[string]any{
		"post": operation,
		"head": map[string]any{"description": "HEAD is not supported", "responses": map[string]any{"405": map[string]any{"description": "Method Not Allowed"}}},
	}
}
