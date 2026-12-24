package httpapi

func addSBOMOpenAPI(document map[string]any, config *SBOMRoutesConfig) {
	if config == nil {
		return
	}
	paths := make(map[string]any)
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	paths["/api/v1/sbom-artifacts"] = map[string]any{"post": map[string]any{
		"summary": "Create and download a bounded signed SBOM artifact", "security": security,
		"parameters":  []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": sbomCreateSchema()}}},
		"responses":   sbomArtifactResponses("Created signed SBOM ZIP"),
	}}
	paths["/api/v1/sbom-artifacts/{artifactId}"] = map[string]any{"get": map[string]any{
		"summary": "Download a retained signed SBOM artifact", "security": security,
		"parameters": []map[string]any{{"name": "artifactId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}},
		"responses":  sbomArtifactResponses("Signed SBOM ZIP"),
	}}
	paths["/api/v1/sbom-verifier-metadata"] = map[string]any{"get": map[string]any{
		"summary": "Download standalone SBOM verifier metadata", "security": security,
		"responses": map[string]any{
			"200": map[string]any{"description": "Canonical verifier metadata", "content": map[string]any{"application/json": map[string]any{}}},
			"400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"},
		},
	}}
	addBrowserSessionPaths(document, paths)
}

func sbomCreateSchema() map[string]any {
	return map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"format", "scope"},
		"properties": map[string]any{
			"format": map[string]any{"type": "string", "enum": []string{"cyclonedx-1.7-json", "spdx-3.0.1-jsonld"}},
			"scope": map[string]any{
				"oneOf": []map[string]any{
					{"type": "object", "additionalProperties": false, "required": []string{"type"}, "properties": map[string]any{"type": map[string]any{"const": "fleet"}}},
					{"type": "object", "additionalProperties": false, "required": []string{"type", "deviceId"}, "properties": map[string]any{"type": map[string]any{"const": "device"}, "deviceId": map[string]any{"type": "string", "format": "uuid"}}},
				},
			},
		},
	}
}

func sbomArtifactResponses(success string) map[string]any {
	return map[string]any{
		"200": map[string]any{"description": success, "content": map[string]any{"application/zip": map[string]any{}}},
		"201": map[string]any{"description": success, "content": map[string]any{"application/zip": map[string]any{}}},
		"400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"},
		"404": map[string]any{"description": "Not Found"}, "503": map[string]any{"description": "Unavailable"},
	}
}
