package httpapi

func addOutboundMailOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	text := map[string]any{"type": "string"}
	address := map[string]any{"type": "string", "format": "email"}
	revision := map[string]any{"type": "integer", "minimum": 0}
	input := closedOpenAPIObject([]string{"transport", "fromAddress", "credential"}, map[string]any{
		"transport":   map[string]any{"type": "string", "enum": []string{"cloudflare-api", "smtp"}},
		"fromAddress": address, "fromName": text, "accountId": text,
		"credential": map[string]any{"type": "string", "writeOnly": true},
	})
	view := closedOpenAPIObject([]string{"revision", "restartPending", "state", "transport", "fromAddress", "fromName", "accountId"}, map[string]any{
		"revision": revision, "restartPending": map[string]any{"type": "boolean"},
		"state":     map[string]any{"type": "string", "enum": []string{"unconfigured", "not-tested", "usable", "failed"}},
		"transport": text, "fromAddress": text, "fromName": text, "accountId": text,
	})
	schemas["OutboundMailViewV1"] = view
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	operation := func(summary, authority string, body map[string]any) map[string]any {
		parameters := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}}
		responses := map[string]any{
			"200": map[string]any{"description": "Masked saved connection state", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/OutboundMailViewV1"}}}},
			"401": map[string]any{"description": "Invalid browser session or CSRF"},
			"403": map[string]any{"description": "Missing authority or confirmation"},
			"503": map[string]any{"description": "Unavailable"},
		}
		op := map[string]any{"summary": summary, "description": authority, "security": security, "responses": responses}
		if body != nil {
			parameters = append(parameters, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": text})
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}}
			responses["400"] = map[string]any{"description": "Invalid connection or request"}
			responses["409"] = map[string]any{"description": "Connection unavailable or replaced since read"}
		}
		op["parameters"] = parameters
		return op
	}
	paths[outboundMailPath] = map[string]any{
		"get": operation("Read outbound mail settings", "Requires governance.read. No credential or test recipient is returned.", nil),
		"put": operation("Replace or disconnect outbound mail", "Requires governance.mutate. A browser needs recent session confirmation. An issuer's admitted agent credential records its exact use without browser state. Saving a null connection disconnects it. Changes apply to delivery workers after restart.", closedOpenAPIObject([]string{"expectedRevision", "connection"}, map[string]any{
			"expectedRevision": revision, "connection": map[string]any{"oneOf": []any{input, map[string]any{"type": "null"}}},
		})),
	}
	paths[outboundMailPath+"/test"] = map[string]any{"post": operation("Test the saved outbound mail connection", "Requires governance.mutate. Uses the saved revision even if a restart is pending. The test state and attributable outcome are recorded together. Usable means the transport accepted the intended recipient, not that the message reached an inbox. A conflict or unavailable response after submission does not retract it. Repeating the request submits a new test.", closedOpenAPIObject([]string{"expectedRevision", "recipient"}, map[string]any{
		"expectedRevision": map[string]any{"type": "integer", "minimum": 1}, "recipient": address,
	}))}
	addBrowserSessionPaths(document, paths)
}
