package httpapi

import protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

func addDependencyEdgeOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	identity := closedOpenAPIObject([]string{"tap", "token"}, map[string]any{"tap": map[string]any{"type": []string{"string", "null"}}, "token": map[string]any{"type": "string", "minLength": 1, "maxLength": protocol.HomebrewDependencyEdgesV1TokenUtf8Bytes}})
	pkg := closedOpenAPIObject([]string{"identity", "declaredDependencies", "installedDependencies"}, map[string]any{"identity": identity, "declaredDependencies": map[string]any{"type": "array", "maxItems": protocol.HomebrewDependencyEdgesV1MaximumEdgesPerPackage, "items": identity}, "installedDependencies": map[string]any{"type": "array", "maxItems": protocol.HomebrewDependencyEdgesV1MaximumEdgesPerPackage, "items": identity}})
	schemas["HomebrewDependencyEdgesV1"] = closedOpenAPIObject([]string{"hashRevision", "collectedAt", "packages"}, map[string]any{"hashRevision": map[string]any{"const": "brewmdm.homebrew-dependency-edges/v1"}, "collectedAt": map[string]any{"type": "string", "format": "date-time"}, "packages": map[string]any{"type": "array", "maxItems": protocol.HomebrewDependencyEdgesV1MaximumPackageRecords, "items": pkg}})
	schemas["DependencyEdgeReceiptV1"] = closedOpenAPIObject([]string{"observationId", "collectedAt", "becameCurrent"}, map[string]any{"observationId": map[string]any{"type": "string", "format": "uuid"}, "collectedAt": map[string]any{"type": "string", "format": "date-time"}, "becameCurrent": map[string]any{"type": "boolean"}})
	paths["/api/v1/agent/dependency-edges"] = map[string]any{"post": map[string]any{
		"summary": "Accept authenticated Homebrew dependency edges", "security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/HomebrewDependencyEdgesV1"}}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Accepted", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/DependencyEdgeReceiptV1"}}}},
			"400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "413": map[string]any{"description": "Payload Too Large"}, "503": map[string]any{"description": "Service Unavailable"},
		},
	}}
}
