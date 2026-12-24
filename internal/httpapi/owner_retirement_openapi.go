package httpapi

func addOwnerRetirementOpenAPI(document map[string]any, maximumDevices uint64) {
	if document == nil || maximumDevices == 0 {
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
	securitySchemes["OwnerSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["OwnerCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	member := closedOpenAPIObject([]string{"deviceId", "authorityVersion"}, map[string]any{
		"deviceId":         map[string]any{"type": "string", "format": "uuid"},
		"authorityVersion": map[string]any{"type": "integer", "minimum": 1},
	})
	receipt := closedOpenAPIObject(
		[]string{"schemaVersion", "retirementId", "retiredByOwnerUserId", "committedAt", "publicState", "members"},
		map[string]any{
			"schemaVersion":        map[string]any{"const": 1},
			"retirementId":         map[string]any{"type": "string", "format": "uuid"},
			"retiredByOwnerUserId": map[string]any{"type": "string", "format": "uuid"},
			"committedAt":          map[string]any{"type": "integer", "minimum": 0},
			"publicState":          map[string]any{"const": "retired"},
			"members": map[string]any{
				"type": "array", "minItems": 1, "maxItems": maximumDevices, "items": member,
			},
		},
	)
	response := closedOpenAPIObject([]string{"messageType", "protocolVersion", "receipt"}, map[string]any{
		"messageType":     map[string]any{"const": "device-retirement-result"},
		"protocolVersion": map[string]any{"const": 1},
		"receipt":         receipt,
	})
	operation := map[string]any{
		"description": "Explicitly retire an exact list of managed endpoints. Requires paired session/CSRF cookies, an exact matching CSRF header, and canonical same-origin browser metadata; Content-Encoding is absent.",
		"security":    []map[string]any{{"OwnerSessionCookie": []string{}, "OwnerCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"},
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Must exactly equal the configured canonical origin"},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		},
		"requestBody": map[string]any{
			"required": true,
			"content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"deviceIds"}, map[string]any{
				"deviceIds": map[string]any{
					"type": "array", "minItems": 1, "maxItems": maximumDevices, "uniqueItems": true,
					"items": map[string]any{"type": "string", "format": "uuid"},
				},
			})}},
		},
		"responses": map[string]any{
			"200": map[string]any{"description": "OK", "content": map[string]any{"application/json": map[string]any{"schema": response}}},
			"400": map[string]any{"description": "Bad Request"},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"404": map[string]any{"description": "Not Found"},
			"405": map[string]any{"description": "Method Not Allowed"},
			"409": map[string]any{"description": "Conflict"},
			"503": map[string]any{"description": "Service Unavailable"},
		},
	}
	paths["/api/v1/device-retirements"] = map[string]any{
		"post": operation,
		"head": map[string]any{"description": "HEAD is not supported", "responses": map[string]any{"405": map[string]any{"description": "Method Not Allowed"}}},
	}
}
