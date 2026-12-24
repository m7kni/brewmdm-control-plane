package httpapi

import protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

func addCommandOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	security, schemas := openAPIComponents(document)
	security["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	digest := map[string]any{"type": "string"}
	uuid := map[string]any{"type": "string", "format": "uuid"}
	integer := map[string]any{"type": "integer", "minimum": 0}
	base := func(schemaID string, fields map[string]any, required ...string) map[string]any {
		properties := map[string]any{"schemaId": map[string]any{"const": schemaID}, "protocolVersion": map[string]any{"const": protocol.OperationCommandProtocolVersion}}
		for name, field := range fields {
			properties[name] = field
		}
		return closedOpenAPIObject(append([]string{"schemaId", "protocolVersion"}, required...), properties)
	}
	packageTarget := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{"kind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}, "identity": map[string]any{"type": "string"}})
	groupTarget := closedOpenAPIObject([]string{"groupId", "revision"}, map[string]any{"groupId": map[string]any{"type": "string", "format": "uuid"}, "revision": map[string]any{"type": "integer", "minimum": 1}})
	schemas["CommandCreateV1"] = closedOpenAPIObject([]string{"subcommand"}, map[string]any{"subcommand": map[string]any{"type": "string", "enum": []string{"config", "doctor", "info", "leaves", "list", "outdated", "search", "services", "deps", "uses"}}, "targetEndpointIds": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string", "format": "uuid"}}, "targetGroup": groupTarget, "target": packageTarget})
	identity := map[string]any{"operationId": uuid, "deliveryAttemptId": uuid, "offerDigest": digest}
	withIdentity := func(extra map[string]any) map[string]any {
		fields := make(map[string]any, len(identity)+len(extra))
		for name, field := range identity {
			fields[name] = field
		}
		for name, field := range extra {
			fields[name] = field
		}
		return fields
	}
	manifest := base(protocol.OperationOutputManifestV1SchemaID, map[string]any{
		"disposition":     map[string]any{"type": "string", "enum": []string{"not-captured", "captured", "truncated"}},
		"chunkDigests":    map[string]any{"type": "array", "maxItems": protocol.OperationOutputChunkCount, "items": digest},
		"aggregateDigest": digest,
		"redactedBytes":   map[string]any{"type": "integer", "minimum": 0, "maximum": protocol.OperationOutputTotalBytes},
		"truncated":       map[string]any{"type": "boolean"},
	}, "disposition", "chunkDigests", "aggregateDigest", "redactedBytes", "truncated")
	failureReason := map[string]any{"type": "string", "enum": []string{"target-authority-changed", "policy-refresh-unavailable", "policy-changed", "authoritative-state-unavailable", "report-construction-or-reservation-unavailable", "mirror-admission-refused", "mirror-admission-unavailable"}}
	schemas["CommandOfferV1"] = base(protocol.CommandOfferV1SchemaID, map[string]any{
		"operationId": uuid, "deliveryAttemptId": uuid, "requestDigest": digest,
		"targetBinding": map[string]any{"type": "object"}, "subcommand": map[string]any{"type": "string"},
		"mutating": map[string]any{"const": false}, "target": map[string]any{"oneOf": []map[string]any{packageTarget, {"type": "null"}}},
		"flags": map[string]any{"type": "array", "maxItems": 0}, "policyIdentity": map[string]any{"type": "object"},
		"offeredAt": integer, "leaseExpiresAt": integer, "offerDigest": digest,
	}, "operationId", "deliveryAttemptId", "requestDigest", "targetBinding", "subcommand", "mutating", "target", "flags", "policyIdentity", "offeredAt", "leaseExpiresAt", "offerDigest")
	schemas["CommandOutputManifestV1"] = manifest
	schemas["CommandOutputChunkV1"] = base(protocol.OperationOutputChunkV1SchemaID, withIdentity(map[string]any{"ordinal": integer, "payloadDigest": digest, "payload": map[string]any{"type": "string"}}), "operationId", "deliveryAttemptId", "offerDigest", "ordinal", "payloadDigest", "payload")
	schemas["CommandOutputChunkReceiptV1"] = base(protocol.OperationOutputChunkReceiptV1SchemaID, withIdentity(map[string]any{"ordinal": integer, "payloadDigest": digest, "acceptedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "ordinal", "payloadDigest", "acceptedAt")
	schemas["CommandResultV1"] = base(protocol.CommandResultV1SchemaID, withIdentity(map[string]any{"journalDigest": digest, "exitStatus": map[string]any{"type": "integer", "minimum": 0, "maximum": protocol.OperationCommandExitStatusMaximum}, "outputManifest": manifest, "completedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "exitStatus", "outputManifest", "completedAt")
	schemas["CommandResultReceiptV1"] = base(protocol.CommandResultReceiptV1SchemaID, withIdentity(map[string]any{"outputManifestDigest": digest, "targetState": map[string]any{"type": "string", "enum": []string{"succeeded", "failed"}}, "acceptedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "outputManifestDigest", "targetState", "acceptedAt")
	schemas["CommandFailureV1"] = base(protocol.OperationFailureRequestV1SchemaID, withIdentity(map[string]any{"journalDigest": digest, "stage": map[string]any{"type": "string", "enum": []string{"prelaunch", "post-start"}}, "failureReason": failureReason, "failedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "stage", "failureReason", "failedAt")
	schemas["CommandFailureReceiptV1"] = base(protocol.OperationFailureReceiptV1SchemaID, withIdentity(map[string]any{"journalDigest": digest, "stage": map[string]any{"type": "string", "enum": []string{"prelaunch", "post-start"}}, "failureReason": failureReason, "targetState": map[string]any{"const": "failed"}, "acceptedAt": integer}), "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "stage", "failureReason", "targetState", "acceptedAt")
	paths["/api/v1/commands"] = map[string]any{"get": map[string]any{"summary": "List read-only command invocations, newest first", "parameters": []map[string]any{{"name": "before", "in": "query", "required": false, "description": "The nextCursor of the previous page; lists older invocations.", "schema": uuid}}, "responses": map[string]any{"200": map[string]any{"description": "OK"}, "400": map[string]any{"description": "Bad Request"}}}, "post": map[string]any{"summary": "Run an allowlisted read-only command", "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/CommandCreateV1"}}}}, "responses": map[string]any{"201": map[string]any{"description": "Created. leftOut names each requested Mac that was left out, with the reason"}, "400": map[string]any{"description": "Bad Request"}, "404": map[string]any{"description": "Group revision not found"}, "409": map[string]any{"description": "The target state changed, a device cannot run the command, or the server lost the policy signing key for every selected Mac (policy-key-lost)."}, "403": map[string]any{"description": "Forbidden"}}}}
	document["paths"].(map[string]any)["/api/v1/agent/commands"] = map[string]any{
		"get":  map[string]any{"summary": "Lease the next read-only command", "security": []map[string]any{{"DeviceSessionBearer": []string{}}}, "responses": map[string]any{"200": map[string]any{"description": "Offer", "content": map[string]any{"application/json": map[string]any{"schema": ref("CommandOfferV1")}}}, "204": map[string]any{"description": "No command available"}, "401": map[string]any{"description": "Unauthorized"}}},
		"post": map[string]any{"summary": "Ingest command output, result, or failure", "security": []map[string]any{{"DeviceSessionBearer": []string{}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{ref("CommandOutputChunkV1"), ref("CommandResultV1"), ref("CommandFailureV1")}}}}}, "responses": map[string]any{"200": map[string]any{"description": "Accepted", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{ref("CommandOutputChunkReceiptV1"), ref("CommandResultReceiptV1"), ref("CommandFailureReceiptV1")}}}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}}},
	}
	addBrowserSessionPaths(document, paths)
}
