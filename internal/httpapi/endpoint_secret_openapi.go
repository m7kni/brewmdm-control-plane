package httpapi

import protocolsecret "github.com/m7kni/brewmdm-protocol/go/endpointsecret"

func addEndpointSecretOpenAPI(document map[string]any, config *EndpointSecretRoutesConfig) {
	if config == nil {
		return
	}
	paths := make(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	uuid := map[string]any{"type": "string", "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	nullableTimestamp := map[string]any{"oneOf": []map[string]any{timestamp, {"type": "null"}}}
	nullableUUID := map[string]any{"oneOf": []map[string]any{uuid, {"type": "null"}}}
	targets := closedOpenAPIObject([]string{"endpointIds", "groupIds"}, map[string]any{"endpointIds": map[string]any{"type": "array", "uniqueItems": true, "items": uuid}, "groupIds": map[string]any{"type": "array", "uniqueItems": true, "items": uuid}})
	metadata := closedOpenAPIObject([]string{"id", "revisionId", "displayName", "environmentVariableName", "targets", "createdAt", "rotatedAt", "deletedAt"}, map[string]any{
		"id": uuid, "revisionId": nullableUUID, "displayName": map[string]any{"type": "string", "minLength": 1},
		"environmentVariableName": map[string]any{"type": "string", "pattern": "^[A-Za-z_][A-Za-z0-9_]*$", "maxLength": protocolsecret.EndpointSecretV1EnvironmentVariableNameAsciiBytesMaximum},
		"targets":                 targets, "createdAt": timestamp, "rotatedAt": nullableTimestamp, "deletedAt": nullableTimestamp,
	})
	metadata["properties"].(map[string]any)["skippedTargets"] = skippedTargetsSchema()
	set := closedOpenAPIObject([]string{"displayName", "environmentVariableName", "value", "targets"}, map[string]any{
		"displayName": map[string]any{"type": "string", "minLength": 1}, "environmentVariableName": metadata["properties"].(map[string]any)["environmentVariableName"],
		"value": map[string]any{"type": "string", "minLength": 1, "maxLength": protocolsecret.EndpointSecretV1WrappedValueUtf8BytesMaximum}, "targets": targets,
	})
	rotate := closedOpenAPIObject([]string{"value"}, map[string]any{"value": map[string]any{"type": "string", "minLength": 1, "maxLength": protocolsecret.EndpointSecretV1WrappedValueUtf8BytesMaximum}})
	binding := closedOpenAPIObject([]string{"secretId", "revisionId", "environmentVariableName", "wrappedValue"}, map[string]any{"secretId": uuid, "revisionId": uuid, "environmentVariableName": metadata["properties"].(map[string]any)["environmentVariableName"], "wrappedValue": map[string]any{"type": "string", "minLength": 1, "maxLength": protocolsecret.EndpointSecretV1WrappedValueUtf8BytesMaximum}})
	receiptBinding := closedOpenAPIObject([]string{"secretId", "revisionId", "environmentVariableName"}, map[string]any{"secretId": uuid, "revisionId": uuid, "environmentVariableName": metadata["properties"].(map[string]any)["environmentVariableName"]})
	common := map[string]any{"schemaId": map[string]any{"type": "string"}, "protocolVersion": map[string]any{"const": 1}, "operationId": uuid, "deliveryAttemptId": uuid, "offerDigest": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}, "deliveryId": uuid}
	deliveryProperties := cloneEndpointSecretProperties(common)
	deliveryProperties["bindings"] = map[string]any{"type": "array", "minItems": 1, "maxItems": protocolsecret.EndpointSecretV1DeliverySecretsMaximum, "items": binding}
	delivery := closedOpenAPIObject([]string{"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "deliveryId", "bindings"}, deliveryProperties)
	receiptProperties := cloneEndpointSecretProperties(common)
	receiptProperties["bindings"] = map[string]any{"type": "array", "minItems": 1, "maxItems": protocolsecret.EndpointSecretV1DeliverySecretsMaximum, "items": receiptBinding}
	receiptProperties["acceptedAt"] = map[string]any{"type": "integer", "minimum": 0, "maximum": protocolsecret.EndpointSecretV1MaximumSafeInteger}
	receipt := closedOpenAPIObject([]string{"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "deliveryId", "bindings", "acceptedAt"}, receiptProperties)
	schemas["EndpointSecretMetadataV1"] = metadata
	schemas["EndpointSecretDeliveryV1"] = delivery
	schemas["EndpointSecretReceiptV1"] = receipt

	browserSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	csrf := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	responses := func(success string, schema map[string]any) map[string]any {
		return map[string]any{success: map[string]any{"description": "Success", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Service Unavailable"}}
	}
	paths["/api/v1/endpoint-secrets"] = map[string]any{
		"get":  map[string]any{"summary": "List write-only endpoint secret metadata", "security": browserSecurity, "parameters": csrf, "responses": responses("200", closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": metadata}}))},
		"post": map[string]any{"summary": "Set a write-only endpoint secret", "security": browserSecurity, "parameters": csrf, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": set}}}, "responses": responses("201", metadata)},
	}
	paths["/api/v1/endpoint-secrets/{secretId}/rotate"] = map[string]any{"post": map[string]any{"summary": "Rotate a write-only endpoint secret", "security": browserSecurity, "parameters": append([]map[string]any{{"name": "secretId", "in": "path", "required": true, "schema": uuid}}, csrf...), "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": rotate}}}, "responses": responses("200", metadata)}}
	paths["/api/v1/endpoint-secrets/{secretId}"] = map[string]any{"get": map[string]any{"summary": "Read write-only endpoint secret metadata", "security": browserSecurity, "parameters": append([]map[string]any{{"name": "secretId", "in": "path", "required": true, "schema": uuid}}, csrf...), "responses": responses("200", metadata)}, "delete": map[string]any{"summary": "Delete an endpoint secret", "security": browserSecurity, "parameters": append([]map[string]any{{"name": "secretId", "in": "path", "required": true, "schema": uuid}}, csrf...), "responses": map[string]any{"204": map[string]any{"description": "Deleted"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Not Found"}, "503": map[string]any{"description": "Service Unavailable"}}}}
	agentSecurity := []map[string]any{{"DeviceSessionBearer": []string{}}}
	correlation := []map[string]any{{"name": "operationId", "in": "query", "required": true, "schema": uuid}, {"name": "deliveryAttemptId", "in": "query", "required": true, "schema": uuid}, {"name": "offerDigest", "in": "query", "required": true, "schema": common["offerDigest"]}}
	document["paths"].(map[string]any)["/api/v1/agent/endpoint-secrets"] = map[string]any{
		"get":  map[string]any{"summary": "Deliver operation-scoped endpoint secrets", "security": agentSecurity, "parameters": correlation, "responses": map[string]any{"200": map[string]any{"description": "Delivery", "content": map[string]any{"application/json": map[string]any{"schema": delivery}}}, "204": map[string]any{"description": "No applicable bindings"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Authoritative state unavailable"}, "503": map[string]any{"description": "Service Unavailable"}}},
		"post": map[string]any{"summary": "Accept an endpoint secret receipt", "security": agentSecurity, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": receipt}}}, "responses": map[string]any{"200": map[string]any{"description": "Receipt", "content": map[string]any{"application/json": map[string]any{"schema": receipt}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Authoritative state unavailable"}, "503": map[string]any{"description": "Service Unavailable"}}},
	}
	addBrowserSessionPaths(document, paths)
}

func cloneEndpointSecretProperties(source map[string]any) map[string]any {
	result := make(map[string]any, len(source)+2)
	for key, value := range source {
		result[key] = value
	}
	return result
}
