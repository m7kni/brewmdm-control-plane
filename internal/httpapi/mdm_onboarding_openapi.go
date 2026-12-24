package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"

// addMDMPushImportOpenAPI declares only the existing certificate import route.
func addMDMPushImportOpenAPI(document map[string]any) {
	security, _ := openAPIComponents(document)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	parameters := []map[string]any{
		{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1}},
		{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "description": "Canonical instance HTTPS origin"}},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	operation := map[string]any{
		"summary":     "Import the returned MDM push certificate",
		"description": "Requires a structural native Owner session on the signed-in session (no passkey step-up: the push private key never leaves custody); the enrolment OIDC exception does not apply. A topic-changing renewal is refused with mdm-push-topic-changed; a wrong certificate or other conflict remains invalid-state. No certificate is changed on refusal. No Idempotency-Key is required.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  parameters,
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"certificate", "accountHint"}, map[string]any{
			"certificate": map[string]any{"type": "string", "contentEncoding": "base64", "maxLength": onboarding.MaxCSRBytes * 2, "description": "Canonical base64 of one PEM or DER certificate"},
			"accountHint": map[string]any{"type": "string"},
		})}}},
		"responses": map[string]any{"204": map[string]any{"description": "Certificate saved; no body", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}}},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
	response := operation["responses"].(map[string]any)["409"].(map[string]any)
	response["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
		ownerErrorBodyOpenAPI("invalid-state"),
		closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
			"error":     map[string]any{"const": "mdm-push-topic-changed"},
			"cause":     map[string]any{"const": "The returned certificate changes the recorded push topic."},
			"retryable": map[string]any{"const": false},
			"requestId": map[string]any{"type": "string", "minLength": 1},
		}),
	}}}}
	document["paths"].(map[string]any)["/api/v1/mdm/onboarding/{id}/certificate"] = map[string]any{"post": operation}
}
