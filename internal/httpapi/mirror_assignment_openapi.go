package httpapi

import protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

func addMirrorWithdrawalOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	uuid := map[string]any{"type": "string", "format": "uuid", "pattern": protocol.HomebrewMirrorAssignmentV1UUIDPattern}
	revision := map[string]any{"type": "integer", "minimum": 1, "maximum": protocol.HomebrewMirrorAssignmentV1MaximumSafeInteger}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	identity := closedOpenAPIObject([]string{"assignmentId", "assignmentRevision", "assignmentDigest"}, map[string]any{
		"assignmentId": uuid, "assignmentRevision": revision,
		"assignmentDigest": map[string]any{"type": "string", "pattern": protocol.HomebrewMirrorAssignmentV1SHA256Base64URLPattern},
	})
	withdrawal := closedOpenAPIObject([]string{"withdrawalId", "instanceId", "endpointId", "previousAssignment", "withdrawnAt"}, map[string]any{
		"withdrawalId": uuid, "instanceId": uuid, "endpointId": uuid, "previousAssignment": identity, "withdrawnAt": timestamp,
	})
	const readSchema, withdrawalSchema = "HomebrewMirrorTargetStatus", "HomebrewMirrorWithdrawal"
	schemas[withdrawalSchema] = withdrawal
	schemas[readSchema] = closedOpenAPIObject([]string{"instanceId", "endpointId", "intent"}, map[string]any{
		"instanceId": uuid, "endpointId": uuid, "intent": map[string]any{"type": "string", "enum": []string{"assigned", "unassigned"}},
		"assignment": identity, "withdrawal": map[string]any{"$ref": "#/components/schemas/" + withdrawalSchema},
		"clearReceivedAt": map[string]any{"type": "string", "format": "date-time", "description": "Server receipt time of the exact clear; absent until observed"},
	})
	responses := func(description, schema string) map[string]any {
		return map[string]any{
			"200": map[string]any{"description": description, "headers": noStoreOpenAPIHeader(), "content": map[string]any{
				"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + schema}},
			}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"},
			"404": map[string]any{"description": "Active endpoint not found"}, "503": map[string]any{"description": "Service unavailable"},
		}
	}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	param := func(name, in string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": in, "required": true, "schema": schema}
	}
	endpoint := param("deviceId", "path", uuid)
	csrf := param("X-CSRF-Token", "header", map[string]any{"type": "string"})
	paths[mirrorAssignmentTargetPath] = map[string]any{"get": map[string]any{
		"summary": "Read mirror assignment intent and exact clear evidence for one endpoint", "security": security,
		"parameters": []map[string]any{endpoint, csrf}, "responses": responses("Current endpoint assignment intent", readSchema),
	}}
	withdrawalResponses := responses("Committed withdrawal or historical replay; use the scoped read for current intent", withdrawalSchema)
	withdrawalResponses["409"] = map[string]any{"description": "Expected assignment or replay key conflicts, or a mirror-admitted attempt is in flight. In-flight conflicts can be retried after the attempt finishes."}
	paths[mirrorAssignmentWithdrawalPath] = map[string]any{"delete": map[string]any{
		"summary": "Withdraw the exact current mirror assignment from one endpoint", "security": security,
		"parameters": []map[string]any{endpoint, csrf, param("assignmentId", "path", uuid), param("assignmentRevision", "path", revision),
			param("If-Match", "header", map[string]any{"type": "string", "pattern": `^"[A-Za-z0-9_-]{43}"$`}),
			param("Idempotency-Key", "header", map[string]any{"type": "string", "minLength": 16})},
		"responses": withdrawalResponses,
	}}
	addBrowserSessionPaths(document, paths)
}

func addMirrorAssignmentOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	security, schemas := openAPIComponents(document)
	security["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}

	uuid := map[string]any{"type": "string", "format": "uuid", "pattern": protocol.HomebrewMirrorAssignmentV1UUIDPattern}
	digest := map[string]any{"type": "string", "pattern": protocol.HomebrewMirrorAssignmentV1SHA256Base64URLPattern}
	revision := map[string]any{"type": "integer", "minimum": 1, "maximum": protocol.HomebrewMirrorAssignmentV1MaximumSafeInteger}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	assignment := closedOpenAPIObject(
		[]string{"schemaId", "protocolVersion", "instanceId", "assignmentId", "assignmentRevision", "materialisationPlanId", "materialisationPlanDigest", "configuration"},
		map[string]any{
			"schemaId":                  map[string]any{"const": protocol.HomebrewMirrorAssignmentV1SchemaID},
			"protocolVersion":           map[string]any{"const": protocol.HomebrewMirrorAssignmentV1ProtocolVersion},
			"instanceId":                uuid,
			"assignmentId":              uuid,
			"assignmentRevision":        revision,
			"materialisationPlanId":     uuid,
			"materialisationPlanDigest": digest,
			"configuration":             map[string]any{"type": "object"},
		},
	)
	receipt := closedOpenAPIObject(
		[]string{"schemaId", "protocolVersion", "receiptId", "instanceId", "deviceId", "assignmentId", "assignmentRevision", "materialisationPlanId", "materialisationPlanDigest", "assignmentDigest", "retainedAt"},
		map[string]any{
			"schemaId":                  map[string]any{"const": protocol.HomebrewMirrorAssignmentReceiptV1SchemaID},
			"protocolVersion":           map[string]any{"const": protocol.HomebrewMirrorAssignmentV1ProtocolVersion},
			"receiptId":                 uuid,
			"instanceId":                uuid,
			"deviceId":                  uuid,
			"assignmentId":              uuid,
			"assignmentRevision":        revision,
			"materialisationPlanId":     uuid,
			"materialisationPlanDigest": digest,
			"assignmentDigest":          digest,
			"retainedAt":                timestamp,
		},
	)
	effective := closedOpenAPIObject(
		[]string{"schemaId", "protocolVersion", "reportId", "instanceId", "deviceId", "effectiveState", "assignmentId", "assignmentRevision", "materialisationPlanId", "materialisationPlanDigest", "assignmentDigest", "transitionedAt"},
		map[string]any{
			"schemaId":                  map[string]any{"const": protocol.HomebrewMirrorEffectiveReportV1SchemaID},
			"protocolVersion":           map[string]any{"const": protocol.HomebrewMirrorAssignmentV1ProtocolVersion},
			"reportId":                  uuid,
			"instanceId":                uuid,
			"deviceId":                  uuid,
			"effectiveState":            map[string]any{"type": "string", "enum": []string{string(protocol.HomebrewMirrorEffectiveStateSelectedV1), string(protocol.HomebrewMirrorEffectiveStateClearedV1)}},
			"assignmentId":              uuid,
			"assignmentRevision":        revision,
			"materialisationPlanId":     uuid,
			"materialisationPlanDigest": digest,
			"assignmentDigest":          digest,
			"transitionedAt":            timestamp,
		},
	)
	schemas["HomebrewMirrorAssignmentV1"] = assignment
	schemas["HomebrewMirrorAssignmentReceiptV1"] = receipt
	schemas["HomebrewMirrorEffectiveReportV1"] = effective

	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	jsonBody := func(name string) map[string]any {
		return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref(name)}}}
	}
	noStoreResponses := func(entries map[string]string) map[string]any {
		responses := make(map[string]any, len(entries))
		for status, description := range entries {
			responses[status] = map[string]any{"description": description, "headers": noStoreOpenAPIHeader()}
		}
		return responses
	}
	agentSecurity := []map[string]any{{"DeviceSessionBearer": []string{}}}
	browserSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	browserParameters := []map[string]any{
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 16}},
	}

	resolveResponses := noStoreResponses(map[string]string{
		"400": "Invalid request",
		"401": "Unauthorized",
		"409": "Conflict",
		"503": "Service unavailable",
	})
	resolveResponses["204"] = map[string]any{"description": "The endpoint has no current assignment", "headers": noStoreOpenAPIHeader()}
	resolveResponses["200"] = map[string]any{
		"description": "Assignment",
		"headers": map[string]any{
			"Cache-Control":          map[string]any{"schema": map[string]any{"const": "no-store, no-transform"}},
			"Content-Type":           map[string]any{"schema": map[string]any{"const": "application/json"}},
			"ETag":                   map[string]any{"description": "Strong assignment digest validator", "schema": map[string]any{"type": "string", "pattern": `^"[A-Za-z0-9_-]{43}"$`}},
			"Content-Location":       map[string]any{"schema": map[string]any{"type": "string", "pattern": `^/agent/v1/homebrew-mirror-assignment/revisions/[0-9a-f-]{36}/[1-9][0-9]*$`}},
			"X-Content-Type-Options": map[string]any{"schema": map[string]any{"const": "nosniff"}},
		},
		"content": map[string]any{"application/json": map[string]any{"schema": ref("HomebrewMirrorAssignmentV1")}},
	}
	reportResponses := noStoreResponses(map[string]string{
		"204": "Recorded",
		"400": "Invalid request",
		"401": "Unauthorized",
		"409": "Conflict",
		"503": "Service unavailable",
	})
	document["paths"].(map[string]any)["/agent/v1/homebrew-mirror-assignment/effective"] = map[string]any{
		"get": map[string]any{
			"summary":   "Fetch the selected immutable Homebrew mirror assignment",
			"security":  agentSecurity,
			"responses": resolveResponses,
		},
		"post": map[string]any{
			"summary":     "Report selected or cleared Homebrew mirror assignment state",
			"security":    agentSecurity,
			"requestBody": jsonBody("HomebrewMirrorEffectiveReportV1"),
			"responses":   reportResponses,
		},
	}
	document["paths"].(map[string]any)["/agent/v1/homebrew-mirror-assignment/receipts"] = map[string]any{
		"post": map[string]any{
			"summary":     "Record durable mirror assignment retention",
			"security":    agentSecurity,
			"requestBody": jsonBody("HomebrewMirrorAssignmentReceiptV1"),
			"responses":   reportResponses,
		},
	}
	publishResponses := noStoreResponses(map[string]string{
		"201": "Created",
		"400": "Bad request",
		"401": "Unauthorized",
		"409": "Conflict",
		"503": "Service unavailable",
	})
	paths["/api/v1/homebrew-mirror-assignments"] = map[string]any{
		"post": map[string]any{
			"summary":    "Publish immutable Homebrew mirror assignment targets",
			"security":   browserSecurity,
			"parameters": browserParameters,
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject(
				[]string{"assignment", "endpointIds"},
				map[string]any{
					"assignment":  ref("HomebrewMirrorAssignmentV1"),
					"endpointIds": map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "items": uuid},
				},
			)}}},
			"responses": publishResponses,
		},
	}
	addBrowserSessionPaths(document, paths)
}
