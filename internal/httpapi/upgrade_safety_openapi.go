package httpapi

import (
	protocol "github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

// addUpgradeSafetyOpenAPI documents the endpoint-to-server deferral status
// route. The request body is the protocol's closed upgrade-safety status
// record, strictly decoded by the server; the response carries its receipt.
func addUpgradeSafetyOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	digest := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}
	schemas["UpgradeSafetyStatusV1"] = map[string]any{
		"type":        "object",
		"description": "An upgrade-safety deferral status (" + protocol.StatusSchemaIDV1 + "), at most the protocol's statusIngressBytes, decoded strictly by the server.",
	}
	schemas["UpgradeSafetyReceiptV1"] = closedOpenAPIObject(
		[]string{"schemaId", "protocolVersion", "deferralId", "sequence", "statusDigest", "acceptedState", "acceptedAt", "receiptDigest"},
		map[string]any{
			"schemaId":        map[string]any{"const": protocol.ReceiptSchemaIDV1},
			"protocolVersion": map[string]any{"const": protocol.ProtocolVersion},
			"deferralId":      map[string]any{"type": "string", "format": "uuid"},
			"sequence":        map[string]any{"type": "integer", "minimum": 0, "maximum": protocol.MaximumStatusSequence},
			"statusDigest":    digest,
			"acceptedState":   map[string]any{"type": "string"},
			"acceptedAt":      map[string]any{"type": "integer", "minimum": 0, "maximum": protocol.MaximumUnixSeconds},
			"receiptDigest":   digest,
		},
	)
	response := closedOpenAPIObject([]string{"status", "receipt"}, map[string]any{
		"status":  map[string]any{"type": "string", "enum": []string{"committed", "replayed"}},
		"receipt": map[string]any{"$ref": "#/components/schemas/UpgradeSafetyReceiptV1"},
	})
	paths["/agent/v1/upgrade-safety/status"] = map[string]any{"post": map[string]any{
		"summary":     "Report the authenticated endpoint's upgrade-safety deferral status",
		"security":    []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/UpgradeSafetyStatusV1"}}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Committed or replayed", "content": map[string]any{"application/json": map[string]any{"schema": response}}},
			"400": map[string]any{"description": "Bad Request"},
			"401": map[string]any{"description": "Unauthorized"},
			"409": map[string]any{"description": "The status conflicts with its chain or names no retained upgrade offer"},
			"410": map[string]any{"description": "The replay coordinate was compacted or its terminal retention expired"},
			"413": map[string]any{"description": "Request Entity Too Large"},
			"503": map[string]any{"description": "Service Unavailable"},
		},
	}}
}
