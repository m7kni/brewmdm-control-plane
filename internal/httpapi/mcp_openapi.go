package httpapi

func addMCPReadOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	paths[mcpPath] = map[string]any{"post": map[string]any{
		"summary":      "Read masked fleet and policy data over MCP",
		"description":  "Stateless Streamable HTTP with JSON replies. Call tools/list to discover the tools covered by the current issuer and the token's read scopes or selected actions. Selected tokens use the same device limits as the corresponding GET. No SSE, browser session or agent credential is accepted.",
		"security":     []map[string]any{{"APITokenBearer": []string{}}},
		"externalDocs": map[string]any{"url": "https://modelcontextprotocol.io/specification/2025-11-25/basic/transports"},
		"parameters":   []map[string]any{{"name": mcpVersionHeader, "in": "header", "schema": map[string]any{"type": "string", "enum": []string{mcpVersion, mcpEarlierVersion}}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"jsonrpc", "method"}, map[string]any{
			"jsonrpc": map[string]any{"const": "2.0"}, "method": map[string]any{"type": "string"},
			"id": map[string]any{"type": []string{"string", "integer"}}, "params": map[string]any{"type": "object"},
		})}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "JSON-RPC response, including tool errors", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}},
			"202": map[string]any{"description": "Notification accepted"},
			"400": map[string]any{"description": "Bad Request"},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"409": map[string]any{"description": "Credential use is busy"},
			"413": map[string]any{"description": "Request body exceeds the MCP limit"},
			"429": map[string]any{"description": "Too Many Requests", "headers": map[string]any{"Retry-After": map[string]any{"required": true, "schema": map[string]any{"type": "integer", "minimum": 1}}}},
			"503": map[string]any{"description": "Service Unavailable"},
		},
	}}
}
