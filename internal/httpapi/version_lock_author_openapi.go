package httpapi

func addVersionLockAuthorOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	paths[versionLockAuthorPath] = map[string]any{"post": map[string]any{
		"summary":  "Generate an advisory version lock from a saved Brewfile and a signed Homebrew snapshot",
		"security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			{"name": "brewfileId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			{"name": "configurationRevision", "in": "path", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "description": "Unmodified Homebrew JWS packages document for one supported arm64 macOS bottle tag."}}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Generated manifest or identical existing manifest", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"manifestId", "manifestDigest", "snapshotId", "createdAt"}, map[string]any{
				"manifestId":     map[string]any{"type": "string", "format": "uuid"},
				"manifestDigest": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"},
				"snapshotId":     map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"},
				"createdAt":      map[string]any{"type": "string", "format": "date-time"},
			})}}},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Browser authentication required"},
			"403": map[string]any{"description": "Browser Brewfile management authority required"},
			"404": map[string]any{"description": "Brewfile not found"},
			"409": map[string]any{"description": "Brewfile changed or source digest does not match"},
			"422": map[string]any{"description": "Snapshot or Brewfile cannot produce a complete bottled formula closure"},
			"503": map[string]any{"description": "Generation unavailable"},
		},
	}}
	addBrowserSessionPaths(document, paths)
}
