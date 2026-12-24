package httpapi

func addCredentialAlarmOpenAPI(document map[string]any) {
	_, schemas := openAPIComponents(document)
	paths := document["paths"].(map[string]any)
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	alarm := closedOpenAPIObject([]string{"expiresAt", "kind", "recordedAt", "window"}, map[string]any{
		"kind":       map[string]any{"type": "string", "enum": []string{"ade-token", "apple-business-api", "apps-and-books-token", "push-certificate", "tls-chain"}},
		"expiresAt":  timestamp,
		"window":     map[string]any{"type": "string", "enum": []string{"60d", "30d", "14d", "7d", "expired"}},
		"recordedAt": timestamp,
	})
	schemas["CredentialAlarmRead"] = closedOpenAPIObject([]string{"alarms", "asOf"}, map[string]any{
		"asOf":   timestamp,
		"alarms": map[string]any{"type": "array", "maxItems": 5, "items": alarm, "description": "At most one alarm per credential kind: the latest claim whose expiry is still the credential's current expiry. Empty when no credential is inside its alarm schedule."},
	})
	responses := map[string]any{"200": map[string]any{"description": "Current instance credential expiry alarms", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/CredentialAlarmRead"}}}}}
	for code, description := range map[string]string{"400": "Invalid request", "401": "Unauthorized", "403": "Forbidden", "503": "Storage unavailable or bounded response exceeded"} {
		responses[code] = map[string]any{"description": description}
	}
	operation := map[string]any{
		"summary":     "Read current instance credential expiry alarms",
		"description": "fleet.read reauthorized against a live general session in one read-only repeatable-read snapshot; a fresh session is not required. Returns kind, expiresAt, window and recordedAt per alarmed credential and nothing else: no account hint, server identity, topic, host, token or certificate material. The tls-chain kind is the earliest expiry across the TLS chains the public origins present, from the latest handshake observation. The apple-business-api kind is the configured custody expiry of the customer's Apple Business API key, from the latest custody observation. The apps-and-books-token kind is the earliest active custody record expiry across the Apps and Books locations. A renewed credential's earlier claims are excluded. No body, query, Content-Type, Content-Encoding or Idempotency-Key; matching browser CSRF cookie/header even for GET; same-origin Fetch Metadata.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}},
		"responses":   responses,
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	paths[credentialAlarmsPath] = map[string]any{"get": operation}
}
