package httpapi

import "github.com/m7kni/brewmdm-protocol/go/agentdiagnostics"

func addDiagnosticsLevelOpenAPI(document map[string]any, _ *DiagnosticsLevelRoutesConfig) {
	_, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	paths := make(map[string]any)
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	parameters := []any{map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	level := map[string]any{"type": "string", "enum": []string{"error", "info", "debug"}}
	levels := closedOpenAPIObject([]string{"daemon", "containment", "rootHelper"}, map[string]any{"daemon": level, "containment": level, "rootHelper": level})
	request := closedOpenAPIObject([]string{"levels", "expiresInSeconds"}, map[string]any{"levels": levels, "expiresInSeconds": map[string]any{"type": "integer", "minimum": 1, "maximum": agentdiagnostics.AgentDiagnosticsV1MaximumRaisedLevelSeconds}})
	configuration := closedOpenAPIObject([]string{"levels", "issuedAt", "expiresAt", "source"}, map[string]any{"levels": levels, "issuedAt": map[string]any{"type": "integer"}, "expiresAt": map[string]any{"type": "integer"}, "source": map[string]any{"type": "string", "enum": []string{"device", "group", "fleet", "default"}}})
	owner := func(summary string) map[string]any {
		return map[string]any{
			"get":    map[string]any{"summary": "Read " + summary, "security": security, "parameters": parameters, "responses": map[string]any{"200": map[string]any{"description": "Resolved diagnostics configuration", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": configuration}}}}},
			"put":    map[string]any{"summary": "Set " + summary, "security": security, "parameters": parameters, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}}, "responses": map[string]any{"204": map[string]any{"description": "Audited configuration change", "headers": noStoreOpenAPIHeader()}}},
			"delete": map[string]any{"summary": "Clear " + summary, "security": security, "parameters": parameters, "responses": map[string]any{"204": map[string]any{"description": "Audited configuration clear", "headers": noStoreOpenAPIHeader()}}},
		}
	}
	paths["/api/v1/diagnostics-levels"] = owner("the fleet diagnostics default")
	override := closedOpenAPIObject([]string{"id", "name", "levels", "issuedAt", "expiresAt"}, map[string]any{"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"}, "levels": levels, "issuedAt": map[string]any{"type": "integer"}, "expiresAt": map[string]any{"type": "integer"}})
	cursor := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	page := closedOpenAPIObject([]string{"groups", "devices", "nextGroupCursor", "nextDeviceCursor"}, map[string]any{"groups": map[string]any{"type": "array", "items": override}, "devices": map[string]any{"type": "array", "items": override}, "nextGroupCursor": cursor, "nextDeviceCursor": cursor})
	paths["/api/v1/diagnostics-levels/overrides"] = map[string]any{"get": map[string]any{"summary": "List active group and device diagnostics overrides", "security": security, "parameters": append(parameters, map[string]any{"name": "groupAfter", "in": "query", "schema": map[string]any{"type": "string", "format": "uuid"}}, map[string]any{"name": "deviceAfter", "in": "query", "schema": map[string]any{"type": "string", "format": "uuid"}}), "responses": map[string]any{"200": map[string]any{"description": "Bounded active override pages", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": page}}}}}}
	paths["/api/v1/devices/{deviceId}/diagnostics-levels"] = withUUIDPath(owner("one device's resolved diagnostics configuration"), "deviceId")
	paths["/api/v1/device-groups/{groupId}/diagnostics-levels"] = withUUIDPath(owner("one device group's diagnostics configuration"), "groupId")
	addBrowserSessionPaths(document, paths)
}
