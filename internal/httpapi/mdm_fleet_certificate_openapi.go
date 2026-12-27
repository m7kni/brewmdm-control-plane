package httpapi

import adminapi "github.com/m7kni/brewmdm-control-plane/api"

func addFleetCertificateOpenAPI(document map[string]any, limits adminapi.Limits) {
	_, schemas := openAPIComponents(document)
	paths := document["paths"].(map[string]any)
	date := map[string]any{"type": "string", "format": "date-time"}
	ref := map[string]any{"type": "string", "pattern": `^[0-9a-f]{64}$`}
	optionalRef := map[string]any{"type": []string{"string", "null"}, "pattern": ref["pattern"]}
	state := map[string]any{"type": "string", "enum": []string{"valid", "expiring", "expired"}}
	item := closedOpenAPIObject([]string{"enrolmentId", "fingerprint", "issuer", "profile", "expiresAt", "observedAt", "state"}, map[string]any{
		"enrolmentId":       map[string]any{"type": "string", "format": "uuid"},
		"deviceName":        map[string]any{"type": []string{"string", "null"}},
		"logicalName":       map[string]any{"type": []string{"string", "null"}},
		"modelName":         map[string]any{"type": []string{"string", "null"}},
		"serialNumber":      map[string]any{"type": []string{"string", "null"}},
		"fingerprint":       ref,
		"issuer":            optionalRef,
		"profile":           optionalRef,
		"expiresAt":         date,
		"observedAt":        date,
		"state":             state,
		"subjectCommonName": map[string]any{"type": "string"},
		"issuerCommonName":  map[string]any{"type": "string"},
	})
	schemas["FleetCertificatePage"] = closedOpenAPIObject([]string{"thresholdDays", "items", "nextCursor"}, map[string]any{
		"thresholdDays": map[string]any{"type": "integer"},
		"items":         map[string]any{"type": "array", "maxItems": limits.PageItems, "items": item},
		"nextCursor":    map[string]any{"type": []string{"string", "null"}, "maxLength": limits.CursorUTF8Bytes},
	})
	responses := map[string]any{"200": map[string]any{"description": "Current fleet certificates, earliest expiry first", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/FleetCertificatePage"}}}}}
	operation := map[string]any{
		"summary":     "Read the fleet certificate expiry report",
		"description": "Requires fleet.read through a live browser session or a full-access Owner or Admin agent credential. Narrow fleet read tokens are not accepted. Issuer and profile references remain masked grouping keys. Certificate common names are limited to device enrolments readable in detail; full distinguished names and certificate bytes are not returned.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			{"name": "state", "in": "query", "schema": state},
			{"name": "issuer", "in": "query", "schema": ref, "description": "Exact masked issuer reference."},
			{"name": "profile", "in": "query", "schema": ref, "description": "Exact masked certificate profile reference."},
			{"name": "cursor", "in": "query", "schema": map[string]any{"type": "string", "maxLength": limits.CursorUTF8Bytes}, "description": "Continuation from the previous page."},
		},
		"responses": responses,
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	paths[fleetCertificatesPath] = map[string]any{"get": operation}
}
