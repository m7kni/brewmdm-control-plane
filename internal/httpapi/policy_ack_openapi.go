package httpapi

import ack "github.com/m7kni/brewmdm-protocol/go/policyapplicationacknowledgement"

func addPolicyAcknowledgementOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	acknowledgement := closedOpenAPIObject(
		[]string{"schemaId", "protocolVersion", "acknowledgementId", "effectiveRevision", "outcome", "occurredAt"},
		map[string]any{
			"schemaId":          map[string]any{"const": ack.SchemaIDV1},
			"protocolVersion":   map[string]any{"const": ack.PolicyApplicationAcknowledgementV1ProtocolVersion},
			"acknowledgementId": map[string]any{"type": "string", "format": "uuid"},
			"effectiveRevision": map[string]any{"type": "integer", "minimum": 1, "maximum": ack.PolicyApplicationAcknowledgementV1MaximumSafeInteger},
			"outcome":           map[string]any{"type": "string", "enum": []string{"applied", "refused", "failed"}},
			"reason":            map[string]any{"type": "string", "minLength": 1, "maxLength": ack.PolicyApplicationAcknowledgementV1ReasonUTF8Bytes},
			"occurredAt":        map[string]any{"type": "string", "format": "date-time"},
		},
	)
	acknowledgement["allOf"] = []map[string]any{
		{"if": map[string]any{"properties": map[string]any{"outcome": map[string]any{"const": "applied"}}}, "then": map[string]any{"not": map[string]any{"required": []string{"reason"}}}},
		{"if": map[string]any{"properties": map[string]any{"outcome": map[string]any{"enum": []string{"refused", "failed"}}}}, "then": map[string]any{"required": []string{"reason"}}},
	}
	schemas["PolicyApplicationAcknowledgementV1"] = acknowledgement
	receipt := closedOpenAPIObject([]string{"status", "receivedAt"}, map[string]any{
		"status":     map[string]any{"type": "string", "enum": []string{"committed", "replayed"}},
		"receivedAt": map[string]any{"type": "string", "format": "date-time"},
	})
	responses := map[string]any{
		"200": map[string]any{"description": "Committed, or exact historical replay (including delivery header presence and value) at the original server receipt time."},
		"400": map[string]any{"description": "Invalid V1 body or framing, or a malformed, repeated or trailered delivery field."},
		"401": map[string]any{"description": "Unauthorized"},
		"409": map[string]any{"description": "A conflicting acknowledgement ID, an undelivered revision on the legacy path, or a delivery ID that is not current for the authenticated endpoint and supplied revision. None is retryable with the same inputs."},
		"503": map[string]any{"description": "A dependency is unavailable, including a contended MDM channel for a new ID-bearing report. Retry the original V1 body and delivery field unchanged."},
	}
	operation := map[string]any{
		"summary":  "Report the authenticated endpoint's policy application outcome",
		"security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"parameters": []map[string]any{{
			"name": policyDeliveryHeader, "in": "header", "required": false, "schema": policyDeliveryHeaderSchema(),
			"description": "Echo the single initial field from the verified successful effective-policy fetch for this report. Not a credential or part of the V1 body. Absence uses legacy receipt admission; lists, repeats and trailers are invalid.",
		}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/PolicyApplicationAcknowledgementV1"}}}},
		"responses":   responses,
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "409": "policy-delivery-not-current", "503": "unavailable"})
	responses["200"].(map[string]any)["headers"] = responses["409"].(map[string]any)["headers"]
	responses["200"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": receipt}}
	failureSchema := func(code string, retryable bool) map[string]any {
		schema := ownerErrorBodyOpenAPI(code)
		schema["properties"].(map[string]any)["retryable"] = map[string]any{"const": retryable}
		return schema
	}
	responses["409"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
		failureSchema("policy-acknowledgement-conflict", false), failureSchema("policy-revision-undelivered", false), failureSchema("policy-delivery-not-current", false),
	}}}}
	responses["503"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": failureSchema("unavailable", true)}}
	paths["/agent/v1/policy/application-acknowledgements"] = map[string]any{"post": operation}
}

func policyDeliveryHeaderSchema() map[string]any {
	return map[string]any{
		"type": "string", "format": "uuid", "minLength": 36, "maxLength": 36,
		"pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
		"not":     map[string]any{"const": "00000000-0000-0000-0000-000000000000"},
	}
}
