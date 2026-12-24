package httpapi

import contract "github.com/m7kni/brewmdm-protocol/go/runtimesurfacestatus"

func addRuntimeSurfaceStatusOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}

	status := closedOpenAPIObject(
		[]string{"schemaId", "protocolVersion", "state", "reportedAtUnixMilliseconds"},
		map[string]any{
			"schemaId":                   map[string]any{"const": contract.RuntimeSurfaceStatusSchemaIDV1},
			"protocolVersion":            map[string]any{"const": contract.RuntimeSurfaceStatusV1ProtocolVersion},
			"state":                      map[string]any{"type": "string", "enum": []string{"startup-retrying", "surfaces-ready"}},
			"reportedAtUnixMilliseconds": map[string]any{"type": "integer", "minimum": 0, "maximum": contract.RuntimeSurfaceStatusMaximumUnixMillisecondsV1},
		},
	)
	schemas["RuntimeSurfaceStatusV1"] = status

	projection := closedOpenAPIObject([]string{"state", "reportedAt", "updatedAt"}, map[string]any{
		"state":      map[string]any{"type": "string", "enum": []string{"startup-retrying", "surfaces-ready"}},
		"reportedAt": map[string]any{"type": "string", "format": "date-time"},
		"updatedAt":  map[string]any{"type": "string", "format": "date-time"},
	})
	receipt := closedOpenAPIObject([]string{"status", "runtimeSurfaceStatus"}, map[string]any{
		"status":               map[string]any{"type": "string", "enum": []string{"committed", "replayed", "ignored"}},
		"runtimeSurfaceStatus": projection,
	})
	operation := map[string]any{
		"summary":  "Report the authenticated endpoint daemon's runtime-surface state",
		"security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{
			"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/RuntimeSurfaceStatusV1"}},
		}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Current projection", "content": map[string]any{"application/json": map[string]any{"schema": receipt}}},
		},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{
		"400": "invalid-request",
		"401": "unauthorized",
		"409": "runtime-surface-status-conflict",
		"413": "request-too-large",
		"503": "unavailable",
	})
	paths["/agent/v1/runtime-surface-status"] = map[string]any{"post": operation}
}
