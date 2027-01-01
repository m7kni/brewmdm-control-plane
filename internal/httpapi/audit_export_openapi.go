package httpapi

func addAuditExportOpenAPI(document map[string]any, config *AuditExportRoutesConfig, oidcOnly bool) {
	if config == nil {
		return
	}
	paths := document["paths"].(map[string]any)
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	csrf := browserSessionHeaders(true)
	readHeaders := browserReadHeaderParameters()
	paths["/api/v1/audit-events/export"] = map[string]any{"post": map[string]any{
		"summary":  "Download bounded and redacted raw audit evidence",
		"security": security, "parameters": csrf,
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"format", "scope"},
			"properties": map[string]any{
				"format": map[string]any{"type": "string", "enum": []string{"json", "csv"}},
				"scope": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
					"eventTypes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"from":       map[string]any{"type": "string", "format": "date-time"}, "until": map[string]any{"type": "string", "format": "date-time"},
					"category":    map[string]any{"type": "string", "maxLength": 64},
					"actorId":     map[string]any{"type": "string", "description": "Actor UUID or system"},
					"deviceId":    map[string]any{"type": "string", "format": "uuid"},
					"search":      map[string]any{"type": "string", "maxLength": 100},
					"windowToken": map[string]any{"type": "string", "description": "Opaque signed recent-window token returned by the timeline; binds dates, category, actor, device, search and eventTypes"},
				}},
			},
		}}}},
		"responses": map[string]any{
			"201": map[string]any{"description": "Downloadable artifact; bound, truncation, retention and digest are disclosed in content and headers"},
			"400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"},
		},
	}}
	paths["/api/v1/audit-events/exports"] = map[string]any{"get": map[string]any{
		"summary": "List durable audit export jobs", "security": security, "parameters": readHeaders,
		"responses": map[string]any{"200": map[string]any{"description": "Latest durable jobs, including expired rows"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	paths["/api/v1/audit-events/exports/{artifactID}"] = map[string]any{"get": map[string]any{
		"summary": "Download a retained audit export artifact", "security": security,
		"parameters": append([]map[string]any{{"name": "artifactID", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}, readHeaders...),
		"responses":  map[string]any{"200": map[string]any{"description": "Retained artifact"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "404": map[string]any{"description": "Not Found"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	paths["/api/v1/audit-events/export-event-types"] = map[string]any{"get": map[string]any{
		"summary": "List the closed audit event vocabulary", "security": security, "parameters": readHeaders,
		"responses": map[string]any{"200": map[string]any{"description": "Sorted closed event names"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	paths["/api/v1/audit-events/people"] = map[string]any{"get": map[string]any{
		"summary": "Find people for the audit actor filter", "security": security,
		"parameters": append([]map[string]any{{"name": "q", "in": "query", "schema": map[string]any{"type": "string", "maxLength": 200}}}, readHeaders...),
		"responses":  map[string]any{"200": map[string]any{"description": "Up to 50 person IDs and current display labels, without email addresses"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	paths["/api/v1/audit-events/emergency"] = map[string]any{"get": map[string]any{
		"summary":  "List retained emergency access events awaiting Owner acknowledgement",
		"security": security, "parameters": readHeaders,
		"responses": map[string]any{"200": map[string]any{"description": "One page of exact event identifiers, kinds and times with a hasMore flag"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	paths["/api/v1/audit-events/emergency/{eventID}/acknowledge"] = map[string]any{"post": map[string]any{
		"summary":    "Record the Owner's acknowledgement of one emergency access event",
		"security":   security,
		"parameters": append([]map[string]any{{"name": "eventID", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}, csrf...),
		"responses":  map[string]any{"204": map[string]any{"description": "The acknowledgement is recorded, including an already acknowledged event"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Not Found"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	addAuditStreamOpenAPI(paths, security, csrf, readHeaders, config, oidcOnly)
	paths["/api/v1/audit-events/timeline"] = map[string]any{"get": map[string]any{
		"summary": "List metadata from an anchored 10,000-raw-event window by signed keyset cursor", "security": security,
		"parameters": append(readHeaders, []map[string]any{
			{"name": "category", "in": "query", "schema": map[string]any{"type": "string"}},
			{"name": "actor", "in": "query", "schema": map[string]any{"type": "string", "description": "Actor UUID or system"}},
			{"name": "device", "in": "query", "schema": map[string]any{"type": "string", "format": "uuid", "description": "Device actor or subject ID"}},
			{"name": "from", "in": "query", "schema": map[string]any{"type": "string", "format": "date-time", "description": "Inclusive window start"}},
			{"name": "until", "in": "query", "schema": map[string]any{"type": "string", "format": "date-time", "description": "Exclusive window end"}},
			{"name": "q", "in": "query", "schema": map[string]any{"type": "string", "maxLength": 100}},
			{"name": "eventNames", "in": "query", "schema": map[string]any{"type": "string", "description": "Comma-separated exact stored event identifiers"}},
			{"name": "cursor", "in": "query", "schema": map[string]any{"type": "string", "description": "Opaque filter-bound keyset continuation"}},
			{"name": "eventId", "in": "query", "schema": map[string]any{"type": "string", "format": "uuid", "description": "Exact event ID in the current timeline window. Can be combined only with from and until. Returns zero or one metadata row and no window or continuation token."}},
		}...),
		"responses": map[string]any{"200": map[string]any{"description": "Up to 50 metadata rows, windowToken and nextCursor, hasMore and windowTruncated; retention and backdated insertions can change membership. Rows can include current display labels and a masked before/after pair; no raw payload is served. Scoped compliance export events carry exportSummary with only kind, scope and rowCount."}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
