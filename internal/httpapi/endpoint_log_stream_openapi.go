package httpapi

import (
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	endpointlogcontract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

func addEndpointLogStreamOpenAPI(document map[string]any, includeAgent, includeOwner bool) {
	if document == nil || (!includeAgent && !includeOwner) {
		return
	}
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}

	addEndpointLogStreamSchemas(schemas)
	deviceSecurity := []map[string]any{{"DeviceSessionBearer": []string{}}}
	ownerSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	deviceID := map[string]any{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"}

	if includeAgent {
		configuration := endpointLogOperation("Read the authenticated endpoint's effective log-stream configuration", deviceSecurity, map[string]any{
			"200": endpointLogJSONResponse("Configuration", endpointLogRef("EndpointLogStreamConfigurationV1")),
			"400": endpointLogErrorResponse("Invalid request"),
			"401": endpointLogErrorResponse("Unauthorized"),
			"405": endpointLogMethodNotAllowedResponse(),
			"503": endpointLogErrorResponse("Unavailable"),
		})
		paths["/agent/v1/endpoint-log-stream/configuration"] = map[string]any{"get": configuration}

		batch := endpointLogOperation("Accept one authenticated endpoint log batch", deviceSecurity, map[string]any{
			"200": endpointLogJSONResponse("Batch receipt", endpointLogRef("EndpointLogBatchReceiptV1")),
			"400": endpointLogErrorResponse("Invalid request"),
			"401": endpointLogErrorResponse("Unauthorized"),
			"405": endpointLogMethodNotAllowedResponse(),
			"503": endpointLogErrorResponse("Unavailable"),
		})
		batch["parameters"] = []map[string]any{
			{"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}},
			{"name": "Content-Encoding", "in": "header", "required": true, "schema": map[string]any{"const": "gzip"}},
		}
		batch["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": endpointLogRef("EndpointLogBatchV1")}}}
		paths["/agent/v1/endpoint-log-stream/batches"] = map[string]any{"post": batch}
	}

	if includeOwner {
		virtualOwnerConfiguration := closedOpenAPIObject([]string{"state", "revision"}, map[string]any{
			"state":    map[string]any{"const": "disabled"},
			"revision": map[string]any{"const": 0},
		})
		persistedOwnerConfiguration := closedOpenAPIObject([]string{"state", "issuedAt", "expiresAt", "revision"}, map[string]any{
			"state":     map[string]any{"type": "string", "enum": []string{"disabled", "enabled"}},
			"issuedAt":  map[string]any{"type": "string", "format": "date-time"},
			"expiresAt": map[string]any{"type": "string", "format": "date-time"},
			"revision":  map[string]any{"type": "integer", "minimum": 1},
		})
		schemas["EndpointLogStreamOwnerConfigurationV1"] = closedOpenAPIObject([]string{"configuration"}, map[string]any{
			"configuration": map[string]any{"oneOf": []map[string]any{virtualOwnerConfiguration, persistedOwnerConfiguration}},
		})
		configurationRead := endpointLogOperation("Read one device's endpoint log-stream configuration", ownerSecurity, map[string]any{
			"200": endpointLogJSONResponse("Configuration", endpointLogRef("EndpointLogStreamOwnerConfigurationV1")),
			"400": endpointLogErrorResponse("Invalid request"),
			"401": endpointLogErrorResponse("Unauthorized"),
			"403": endpointLogErrorResponse("Forbidden"),
			"405": endpointLogMethodNotAllowedResponse(),
			"503": endpointLogErrorResponse("Unavailable"),
		})
		configurationRead["parameters"] = []map[string]any{deviceID, csrf}
		configure := endpointLogOperation("Configure one device's diagnostic endpoint log stream", ownerSecurity, map[string]any{
			"200": endpointLogJSONResponse("Persisted configuration", endpointLogRef("EndpointLogStreamOwnerConfigurationV1")),
			"400": endpointLogErrorResponse("Invalid request"),
			"401": endpointLogErrorResponse("Unauthorized"),
			"403": endpointLogErrorResponse("Forbidden"),
			"409": endpointLogErrorResponse("Configuration revision conflict"),
			"405": endpointLogMethodNotAllowedResponse(),
			"503": endpointLogErrorResponse("Unavailable"),
		})
		configure["parameters"] = []map[string]any{
			deviceID,
			csrf,
			{"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}},
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		}
		configure["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject(
			[]string{"state", "expiresInSeconds", "expectedRevision"},
			map[string]any{
				"state":            map[string]any{"type": "string", "enum": []string{"disabled", "enabled"}},
				"expiresInSeconds": map[string]any{"type": "integer", "minimum": 1, "maximum": endpointlogcontract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds},
				"expectedRevision": map[string]any{"type": "integer", "minimum": 0},
			},
		)}}}
		paths["/api/v1/devices/{deviceId}/endpoint-log-stream"] = map[string]any{"get": configurationRead, "put": configure}

		query := endpointLogOperation("Query one device's bounded endpoint log stream", ownerSecurity, map[string]any{
			"200": endpointLogJSONResponse("Endpoint log records", endpointLogRef("EndpointLogStreamQueryResponseV1")),
			"400": endpointLogErrorResponse("Invalid request"),
			"401": endpointLogErrorResponse("Unauthorized"),
			"403": endpointLogErrorResponse("Forbidden"),
			"405": endpointLogMethodNotAllowedResponse(),
			"503": endpointLogErrorResponse("Unavailable"),
		})
		query["parameters"] = []map[string]any{
			deviceID,
			csrf,
			{"name": "from", "in": "query", "required": true, "schema": map[string]any{"type": "string", "format": "date-time"}},
			{"name": "to", "in": "query", "required": true, "schema": map[string]any{"type": "string", "format": "date-time"}},
			{"name": "component", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": endpointLogComponents}},
			{"name": "event", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": endpointLogEvents}},
			{"name": "stage", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": endpointLogStages}},
			{
				"name": "cause", "in": "query", "required": false,
				"description": "An exact resolve cause must be the sole cause value. It matches retained diagnostic evidence only; matching V1 records still show invalid-response. An empty exact result means no retained exact match. If the exact read is unavailable, try a narrower time window.",
				"schema": map[string]any{"oneOf": []map[string]any{
					endpointLogCauseSchema(),
					{"type": "string", "enum": endpointlogstream.ExactQueryCauses()},
				}},
			},
			{"name": "disposition", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": endpointLogDispositions}},
		}
		paths["/api/v1/devices/{deviceId}/endpoint-log-stream/records"] = map[string]any{"get": query}
	}
}

func endpointLogRef(name string) map[string]any {
	return map[string]any{"$ref": "#/components/schemas/" + name}
}

func endpointLogOperation(description string, security []map[string]any, responses map[string]any) map[string]any {
	return map[string]any{"description": description, "security": security, "responses": responses}
}

func endpointLogJSONResponse(description string, schema map[string]any) map[string]any {
	return map[string]any{
		"description": description,
		"headers":     noStoreOpenAPIHeader(),
		"content":     map[string]any{"application/json": map[string]any{"schema": schema}},
	}
}

func endpointLogErrorResponse(description string) map[string]any {
	return map[string]any{"description": description, "headers": noStoreOpenAPIHeader()}
}

func endpointLogMethodNotAllowedResponse() map[string]any {
	return map[string]any{"description": "Method not allowed", "headers": noStoreOpenAPIHeader()}
}

var endpointLogComponents = []string{"daemon", "containment", "root-helper"}

var endpointLogDebugEvents = []string{
	"enrollment-attempt", "session-retry-scheduled", "policy-reconciliation-attempt", "catalogue-query-succeeded", "root-helper-request-completed",
}

var endpointLogInfoEvents = []string{
	"daemon-started", "enrollment-challenge-presented", "session-established", "policy-converged", "inventory-collection-triggered", "inventory-published",
	"operation-offer-websocket-received", "operation-offer-long-poll-received", "operation-offer-long-poll-fallback", "operation-started", "operation-terminal",
	"catalogue-request-succeeded", "self-install-request-succeeded", "containment-started", "containment-terminal", "root-helper-started", "device-identity-key-recovered",
	"endpoint-update-trust-lineage", "compiled-protocol-revision", "enrollment-identity-provider", "policy-trust-roots", "endpoint-update-assessor", "endpoint-update-target",
}

var endpointLogErrorEvents = []string{
	"enrollment-refused", "policy-reconciliation-refused", "convergence-blocked", "inventory-collection-failed", "inventory-publication-failed",
	"dependency-edges-publication-failed", "custom-attribute-publication-failed", "catalogue-query-failed", "catalogue-request-failed", "self-install-request-failed",
	"root-helper-request-refused", "endpoint-update-poll-failed",
}

var endpointLogEvents = append(append(append([]string{}, endpointLogDebugEvents...), endpointLogInfoEvents...), endpointLogErrorEvents...)

var endpointLogStages = []string{
	"receipt-drain", "terminal-reconcile", "session", "resolve", "staging", "staged-read", "receipt-read", "admission", "download", "assessment", "stage-write", "acknowledgement", "rollback-authorization",
}

var endpointLogCauses = []string{
	"concurrent-run", "binding-conflict", "key-unavailable", "enrollment-failed", "enrollment-invalid-input", "enrollment-terminal", "enrollment-retryable-preapproval", "enrollment-retryable-completion",
	"enrollment-preapproval-outcome-unknown", "enrollment-concurrent-action", "session-unavailable", "session-transient", "session-persistent", "session-terminal", "unavailable", "cancelled",
	"policy-trust-unavailable", "policy-authority-changed", "state-unavailable", "response-rejected", "invalid-report", "request-too-large", "terminal", "invalid-catalogue-formula-identities",
	"inventory-command-failed", "formula-metadata-command-failed", "outdated-command-failed", "version-command-failed", "invalid-inventory-source", "invalid-version-output", "invalid-snapshot",
	"denied", "conflict", "rate-limited", "transport-failure", "invalid-response", "invalid-request", "invalid-origin", "response-too-large", "custody-unavailable", "signing-failed",
	"device-identity-acl-refused", "persistence", "manifest-rejected", "manifest-expired", "rollback-floor", "package-rejected", "assessment-rejected", "staged-package-conflict", "receipt-conflict",
	"rollback-source-absent", "invalid-manifest-identifier", "manifest-undecodable", "trust-root-unknown", "signature-mismatch", "package-identifier-mismatch", "developer-team-mismatch",
	"agent-version-out-of-range", "macos-version-out-of-range", "rollback-directive-mismatch", "unclassified",
}

var endpointLogDispositions = []string{
	"succeeded", "failed", "cancelled", "expired", "denied", "completed", "prelaunch-failed", "post-start-failed", "report-pending", "result-pending", "target-denied",
	"predicted-member-denied", "executed-contained", "executed-with-admitted-divergence", "policy-unavailable-or-corrupt", "prediction-unavailable-or-ambiguous", "pre-state-changed",
	"execution-failed-contained", "containment-breach", "containment-unknown", "available", "state-unavailable", "required-cask-install-unavailable", "operation-failed-closed",
}

func endpointLogCauseSchema() map[string]any {
	return map[string]any{"oneOf": []map[string]any{
		{"type": "string", "enum": endpointLogCauses},
		{"type": "string", "pattern": "^http-[1-5][0-9]{2}$"},
	}}
}

func addEndpointLogStreamSchemas(schemas map[string]any) {
	uint64Decimal := map[string]any{"type": "string", "pattern": "^(?:0|[1-9][0-9]*)$"}
	base64URL := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]+$"}
	safeInteger := map[string]any{"type": "integer", "minimum": 0, "maximum": endpointlogcontract.EndpointLogStreamV1MaximumSafeInteger}
	uuid := map[string]any{"type": "string", "format": "uuid"}

	schemas["EndpointLogStreamConfigurationV1"] = closedOpenAPIObject([]string{"schemaId", "protocolVersion", "state", "issuedAt", "expiresAt", "retentionClass"}, map[string]any{
		"schemaId":        map[string]any{"const": endpointlogcontract.ConfigurationSchemaIDV1},
		"protocolVersion": map[string]any{"const": endpointlogcontract.EndpointLogStreamV1FormatVersion},
		"state":           map[string]any{"type": "string", "enum": []string{"disabled", "enabled"}},
		"issuedAt":        safeInteger,
		"expiresAt":       safeInteger,
		"retentionClass":  map[string]any{"type": "string", "enum": []string{"diagnostic", "audit"}},
	})

	attribute := func(key string, value map[string]any) map[string]any {
		return closedOpenAPIObject([]string{"key", "value"}, map[string]any{"key": map[string]any{"const": key}, "value": closedOpenAPIObject([]string{"stringValue"}, map[string]any{"stringValue": value})})
	}
	componentAttribute := attribute("brewmdm.component", map[string]any{"type": "string", "enum": endpointLogComponents})
	stageAttribute := attribute("brewmdm.stage", map[string]any{"type": "string", "enum": endpointLogStages})
	causeAttribute := attribute("brewmdm.cause", endpointLogCauseSchema())
	dispositionAttribute := attribute("brewmdm.disposition", map[string]any{"type": "string", "enum": endpointLogDispositions})
	attributeSet := func(event []string) map[string]any {
		eventAttribute := attribute("brewmdm.event", map[string]any{"type": "string", "enum": event})
		variants := make([]any, 0, 8)
		for _, optional := range [][]map[string]any{
			{},
			{stageAttribute},
			{causeAttribute},
			{dispositionAttribute},
			{stageAttribute, causeAttribute},
			{stageAttribute, dispositionAttribute},
			{causeAttribute, dispositionAttribute},
			{stageAttribute, causeAttribute, dispositionAttribute},
		} {
			prefix := []map[string]any{componentAttribute, eventAttribute}
			prefix = append(prefix, optional...)
			variants = append(variants, map[string]any{"type": "array", "prefixItems": prefix, "minItems": len(prefix), "maxItems": len(prefix), "items": false})
		}
		return map[string]any{"oneOf": variants}
	}
	record := func(number int, text string, events []string) map[string]any {
		return closedOpenAPIObject([]string{"timeUnixNano", "severityNumber", "severityText", "attributes"}, map[string]any{
			"timeUnixNano":   uint64Decimal,
			"severityNumber": map[string]any{"const": number},
			"severityText":   map[string]any{"const": text},
			"attributes":     attributeSet(events),
		})
	}
	logRecord := map[string]any{"oneOf": []map[string]any{
		record(5, "DEBUG", endpointLogDebugEvents),
		record(9, "INFO", endpointLogInfoEvents),
		record(17, "ERROR", endpointLogErrorEvents),
	}}
	resourceAttributes := map[string]any{
		"type": "array", "prefixItems": []map[string]any{
			attribute("service.name", map[string]any{"const": "brewmdm.endpoint"}),
			attribute("service.namespace", map[string]any{"type": "string", "enum": []string{"uk.brewmdm", "app.brewmdm"}}),
			attribute("telemetry.sdk.name", map[string]any{"const": "brewmdm"}),
			attribute("telemetry.sdk.language", map[string]any{"const": "swift"}),
		}, "minItems": 4, "maxItems": 4, "items": false,
	}
	scopeLogs := closedOpenAPIObject([]string{"scope", "logRecords"}, map[string]any{
		"scope":      closedOpenAPIObject([]string{}, map[string]any{}),
		"logRecords": map[string]any{"type": "array", "minItems": 1, "maxItems": endpointlogcontract.EndpointLogStreamV1BatchRecords, "items": logRecord},
	})
	resourceLogs := closedOpenAPIObject([]string{"resource", "scopeLogs"}, map[string]any{
		"resource":  closedOpenAPIObject([]string{"attributes"}, map[string]any{"attributes": resourceAttributes}),
		"scopeLogs": map[string]any{"type": "array", "prefixItems": []map[string]any{scopeLogs}, "minItems": 1, "maxItems": 1, "items": false},
	})
	lossInterval := closedOpenAPIObject([]string{"firstSequence", "lastSequence", "severity", "reason"}, map[string]any{
		"firstSequence": uint64Decimal,
		"lastSequence":  uint64Decimal,
		"severity":      map[string]any{"type": "string", "enum": []string{"debug", "info", "error"}},
		"reason":        map[string]any{"type": "string", "enum": []string{"buffer-pressure", "record-invalid", "record-oversize", "batch-oversize", "authorization-expired", "batch-expired", "signing-unavailable", "server-refused"}},
	})
	signature := closedOpenAPIObject([]string{"purpose", "domain", "algorithm", "value"}, map[string]any{
		"purpose":   map[string]any{"const": "endpoint-log-batch-v1"},
		"domain":    map[string]any{"const": "brewmdm endpoint-log-batch v1"},
		"algorithm": map[string]any{"const": "p256-sha256-p1363"},
		"value":     base64URL,
	})
	schemas["EndpointLogBatchV1"] = closedOpenAPIObject([]string{"schemaId", "protocolVersion", "batchId", "firstSequence", "lastSequence", "recordCount", "resourceLogs", "lossIntervals", "lossLedgerSha256", "uncompressedPayloadSha256", "signature"}, map[string]any{
		"schemaId":                  map[string]any{"const": endpointlogcontract.BatchSchemaIDV1},
		"protocolVersion":           map[string]any{"const": endpointlogcontract.EndpointLogStreamV1FormatVersion},
		"batchId":                   uuid,
		"firstSequence":             uint64Decimal,
		"lastSequence":              uint64Decimal,
		"recordCount":               uint64Decimal,
		"resourceLogs":              map[string]any{"type": "array", "prefixItems": []map[string]any{resourceLogs}, "minItems": 1, "maxItems": 1, "items": false},
		"lossIntervals":             map[string]any{"type": "array", "maxItems": endpointlogcontract.EndpointLogStreamV1LossLedgerEntries, "items": lossInterval},
		"lossLedgerSha256":          base64URL,
		"uncompressedPayloadSha256": base64URL,
		"signature":                 signature,
	})
	schemas["EndpointLogBatchReceiptV1"] = closedOpenAPIObject([]string{"schemaId", "protocolVersion", "batchId", "firstSequence", "lastSequence", "receivedAt", "streamReceiptId", "disposition"}, map[string]any{
		"schemaId":        map[string]any{"const": endpointlogcontract.ReceiptSchemaIDV1},
		"protocolVersion": map[string]any{"const": endpointlogcontract.EndpointLogStreamV1FormatVersion},
		"batchId":         uuid,
		"firstSequence":   uint64Decimal,
		"lastSequence":    uint64Decimal,
		"receivedAt":      safeInteger,
		"streamReceiptId": uuid,
		"disposition":     map[string]any{"type": "string", "enum": []string{"accepted", "replayed", "refused"}},
	})

	queryRecord := closedOpenAPIObject([]string{"deviceId", "occurredAt", "component", "event"}, map[string]any{
		"deviceId":    uuid,
		"occurredAt":  map[string]any{"type": "string", "format": "date-time"},
		"component":   map[string]any{"type": "string", "enum": endpointLogComponents},
		"event":       map[string]any{"type": "string", "enum": endpointLogEvents},
		"stage":       map[string]any{"type": "string", "enum": endpointLogStages},
		"cause":       endpointLogCauseSchema(),
		"disposition": map[string]any{"type": "string", "enum": endpointLogDispositions},
	})
	schemas["EndpointLogStreamRecordV1"] = queryRecord
	schemas["EndpointLogStreamQueryResponseV1"] = closedOpenAPIObject([]string{"records", "truncated"}, map[string]any{
		"records":   map[string]any{"type": "array", "items": endpointLogRef("EndpointLogStreamRecordV1")},
		"truncated": map[string]any{"type": "boolean"},
	})
}
