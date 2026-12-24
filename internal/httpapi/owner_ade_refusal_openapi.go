package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"

func addOwnerADEMinimumRefusalOpenAPI(document map[string]any) {
	securitySchemes, schemas := openAPIComponents(document)
	addBrowserCookieOpenAPISecurity(securitySchemes)
	version := map[string]any{"type": "string"}
	nullableVersion := map[string]any{"oneOf": []any{version, map[string]any{"type": "null"}}}
	refusal := closedOpenAPIObject([]string{"reason", "receivedAt", "minimumOS", "observedOS", "targetOS"}, map[string]any{
		"reason": map[string]any{"type": "string", "enum": []string{
			string(aderefusal.OSVersionUnavailable), string(aderefusal.UpdateNotSupported),
			string(aderefusal.UpdateDeviceIDUnavailable), string(aderefusal.CatalogueUnavailable),
			string(aderefusal.NoEligibleRelease), string(aderefusal.SoftwareUpdateRequired),
		}},
		"receivedAt": map[string]any{"type": "string", "format": "date-time"},
		"minimumOS":  version,
		"observedOS": nullableVersion,
		"targetOS":   nullableVersion,
	})
	schemas["ADEMinimumOSRefusals"] = closedOpenAPIObject([]string{"configuredMinimumOS", "refusals"}, map[string]any{
		"configuredMinimumOS": version,
		"refusals":            map[string]any{"type": "array", "items": refusal},
	})
	operation := map[string]any{
		"summary":     "Read retained ADE minimum macOS refusals",
		"description": "Browser FleetRead is rechecked in the same read-only snapshot as the retained reason slots. The response does not identify devices or attempts. No body, query, Content-Type, Content-Encoding or Idempotency-Key. This read does not admit enrolment or renew the browser session.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"responses": map[string]any{
			"200": map[string]any{
				"description": "Configured floor and retained reason slots",
				"headers":     map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}},
				"content":     map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/ADEMinimumOSRefusals"}}},
			},
		},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	document["paths"].(map[string]any)["/api/v1/mdm/ade/minimum-os-refusals"] = map[string]any{"get": operation}
}
