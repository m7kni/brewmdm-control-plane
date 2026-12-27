package httpapi

// addAuditStreamOpenAPI documents the continuous audit log destination. It
// adds nothing when the stream is not mounted.
func addAuditStreamOpenAPI(paths map[string]any, security, csrf, readHeaders []map[string]any, config *AuditExportRoutesConfig, oidcOnly bool) {
	if config == nil || config.Stream == nil {
		return
	}
	view := map[string]any{"type": "object", "description": "The destination, its delivery cursor, lag, last delivered event, last failure and any retention gap. Never the secret.", "required": []string{"kind", "host", "hasPath", "hasSecret", "state"},
		"properties": map[string]any{
			"kind":                 map[string]any{"type": "string", "enum": []string{"https", "syslog-tls"}},
			"host":                 map[string]any{"type": "string", "description": "Destination host (and port). The endpoint path can carry a token, so it is write-only like the secret"},
			"hasPath":              map[string]any{"type": "boolean"},
			"hasSecret":            map[string]any{"type": "boolean"},
			"state":                map[string]any{"type": "string", "enum": []string{"active", "paused"}},
			"lastDeliveredEventId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
			"lastDeliveredAt":      map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
			"lastFailureAt":        map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
			"lastFailureCode":      map[string]any{"type": []string{"string", "null"}, "enum": []any{"unreachable", "timeout", "tls", "rejected", "unsafe-destination", "secret-unavailable", "too-large", "server-error", "refused", nil}},
			"consecutiveFailures":  map[string]any{"type": "integer"},
			"nextAttemptAt":        map[string]any{"type": "string", "format": "date-time"},
			"pendingEvents":        map[string]any{"type": "integer", "description": "Events after the cursor, up to 10000"},
			"lagSeconds":           map[string]any{"type": "integer", "description": "Age of the oldest undelivered event; 0 when caught up"},
			"gap": map[string]any{"type": []string{"object", "null"}, "description": "Events the destination missed because it stayed down past the audit retention horizon",
				"properties": map[string]any{"from": map[string]any{"type": "string", "format": "date-time"}, "to": map[string]any{"type": "string", "format": "date-time"}, "detectedAt": map[string]any{"type": "string", "format": "date-time"}, "reported": map[string]any{"type": "boolean"}, "skippedEvents": map[string]any{"type": "array", "maxItems": 100, "items": map[string]any{"type": "string", "format": "uuid"}, "description": "Events the destination refused repeatedly and the stream skipped"}}},
			"updatedAt": map[string]any{"type": "string", "format": "date-time"},
		}}
	okView := map[string]any{"description": "The destination", "content": map[string]any{"application/json": map[string]any{"schema": view}}}
	common := map[string]any{"400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"}}
	responses := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for key, value := range common {
			out[key] = value
		}
		for key, value := range extra {
			out[key] = value
		}
		return out
	}
	notFound := map[string]any{"description": "No destination is configured"}
	proof := "step-up-required: the session must be freshly proved with the native Owner passkey before a secret is sealed"
	if oidcOnly {
		proof = "step-up-required: the signed-in Owner or Admin must recently confirm with the identity provider before the destination can be saved"
	}
	paths[auditStreamPath] = map[string]any{
		"get": map[string]any{"summary": "Read the continuous audit log destination and its delivery status", "security": security, "parameters": readHeaders,
			"responses": responses(map[string]any{"200": okView, "404": notFound})},
		"put": map[string]any{"summary": "Set the continuous audit log destination: an HTTPS endpoint receiving JSON lines or a syslog-over-TLS collector. The secret is sealed and never read back.", "security": security, "parameters": csrf,
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
				"type": "object", "additionalProperties": false, "required": []string{"kind", "endpoint"},
				"properties": map[string]any{
					"kind":     map[string]any{"type": "string", "enum": []string{"https", "syslog-tls"}},
					"endpoint": map[string]any{"type": "string", "maxLength": 2048, "description": "An https URL without credentials or query, or host:port for syslog-tls"},
					"secret":   map[string]any{"type": "string", "minLength": 16, "maxLength": 512, "description": "HTTPS signing secret; required for a new HTTPS destination, empty keeps the stored one"},
				}}}}},
			"responses": responses(map[string]any{"200": okView, "403": map[string]any{"description": proof}})},
		"delete": map[string]any{"summary": "Remove the continuous audit log destination and its sealed secret", "security": security, "parameters": csrf,
			"responses": responses(map[string]any{"204": map[string]any{"description": "Removed"}, "404": notFound})},
	}
	for _, action := range []struct{ path, summary string }{
		{"pause", "Pause delivery; the cursor is kept"},
		{"resume", "Resume delivery from the cursor"},
	} {
		paths["/api/v1/audit-events/stream/"+action.path] = map[string]any{"post": map[string]any{"summary": action.summary, "security": security, "parameters": csrf,
			"responses": responses(map[string]any{"200": okView, "404": notFound})}}
	}
}
