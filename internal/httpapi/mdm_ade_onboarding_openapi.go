package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"

func addMDMADEOnboardingOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	id := map[string]any{"type": "string", "format": "uuid", "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"}
	text := map[string]any{"type": "string"}
	boolean := map[string]any{"type": "boolean"}
	instant := map[string]any{"type": "string", "format": "date-time"}
	nullable := func(s map[string]any) map[string]any {
		return map[string]any{"oneOf": []any{s, map[string]any{"type": "null"}}}
	}
	ref := func(s string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + s} }
	response := func(s string) map[string]any {
		return map[string]any{"description": "Authenticated ADE onboarding result; no-store", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": ref(s)}}}
	}
	modes := []string{"initial", "renew", "adopt-instance-key", "rotate-key"}
	schemas["ADEOnboardingStartResult"] = closedOpenAPIObject([]string{"sessionId", "mode", "certificatePem", "baseVersion", "inventoryStale", "priorKeyIncident"}, map[string]any{"sessionId": id, "mode": map[string]any{"enum": modes}, "certificatePem": text, "baseVersion": nullable(id), "inventoryStale": boolean, "priorKeyIncident": map[string]any{"enum": []any{nil, "key-missing", "key-unusable", "key-compromised", "certificate-expired"}}})
	schemas["ADEOnboardingPreview"] = closedOpenAPIObject([]string{"candidateId", "deadline", "serverUUID", "serverName", "expiresAt", "accountHint", "accountHintChanged"}, map[string]any{"candidateId": id, "deadline": instant, "serverUUID": map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Opaque ASCII identifier; byte-for-byte comparison"}, "serverName": text, "expiresAt": instant, "accountHint": text, "accountHintChanged": boolean})
	schemas["ADEOnboardingStatus"] = closedOpenAPIObject([]string{"state", "activeVersion", "serverUUID", "serverName", "expiresAt", "accountHint", "pending", "candidate", "renewalRequired", "keyRotationRequired", "inventoryStale"}, map[string]any{"state": map[string]any{"enum": []string{"not-configured", "conversion-required", "custody-inconsistent", "pending", "configured", "expired", "provider-rejected"}}, "activeVersion": nullable(id), "serverUUID": nullable(text), "serverName": nullable(text), "expiresAt": nullable(instant), "accountHint": nullable(text), "pending": nullable(ref("ADEOnboardingStartResult")), "candidate": nullable(ref("ADEOnboardingPreview")), "renewalRequired": boolean, "keyRotationRequired": boolean, "inventoryStale": boolean})
	ordinary := closedOpenAPIObject([]string{"mode"}, map[string]any{"mode": map[string]any{"enum": modes[:3]}})
	rotation := closedOpenAPIObject([]string{"mode", "rotationReason", "acknowledgePriorKeyIncident"}, map[string]any{"mode": map[string]any{"const": "rotate-key"}, "rotationReason": map[string]any{"enum": []string{"key-missing", "key-unusable", "key-compromised", "certificate-expired", "planned-rotation"}}, "acknowledgePriorKeyIncident": map[string]any{"const": true}})
	schemas["ADEOnboardingStartRequest"] = map[string]any{"oneOf": []any{ordinary, rotation}}
	limits, _ := ade.OnboardingLimitsV1()
	schemas["ADEOnboardingValidateRequest"] = closedOpenAPIObject([]string{"p7m"}, map[string]any{"p7m": map[string]any{"type": "string", "contentEncoding": "base64", "maxLength": ((limits.CMSBytes + 2) / 3) * 4, "description": "Canonical base64 binary DER CMS EnvelopedData only"}})
	schemas["ADEOnboardingActivateRequest"] = closedOpenAPIObject([]string{"candidateId", "expectedServerUUID", "acknowledgeAccountHintChange"}, map[string]any{"candidateId": id, "expectedServerUUID": text, "acknowledgeAccountHintChange": boolean})
	schemas["ADEOnboardingAbandonRequest"] = closedOpenAPIObject([]string{"expectedBaseVersion", "acknowledgePortalMayHaveChanged"}, map[string]any{"expectedBaseVersion": nullable(id), "acknowledgePortalMayHaveChanged": map[string]any{"const": true}})
	operations := []struct {
		suffix, method, request, result string
		idem                            bool
	}{{"", "get", "", "ADEOnboardingStatus", false}, {"/start", "post", "ADEOnboardingStartRequest", "ADEOnboardingStartResult", true}, {"/recover", "post", "", "ADEOnboardingStartResult", false}, {"/{id}/validate", "post", "ADEOnboardingValidateRequest", "ADEOnboardingPreview", true}, {"/{id}/activate", "post", "ADEOnboardingActivateRequest", "", true}, {"/{id}/abandon", "post", "ADEOnboardingAbandonRequest", "", true}}
	for _, o := range operations {
		parameters := []any{map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}}
		if o.method == "post" {
			for _, header := range [][2]string{{"Origin", "Canonical instance HTTPS origin"}, {"Sec-Fetch-Site", "same-origin"}, {"Sec-Fetch-Mode", "cors"}} {
				name, value := header[0], header[1]
				parameters = append(parameters, map[string]any{"name": name, "in": "header", "required": true, "schema": map[string]any{"type": "string", "description": value}})
			}
		}
		if o.idem {
			parameters = append(parameters, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 16, "maxLength": 512, "pattern": "^[!-~]+$"}})
		}
		if len(o.suffix) > 5 && o.suffix[:5] == "/{id}" {
			parameters = append(parameters, map[string]any{"name": "id", "in": "path", "required": true, "schema": id})
		}
		responses := map[string]any{}
		if o.result != "" {
			responses["200"] = response(o.result)
		} else {
			responses["204"] = map[string]any{"description": "Atomic activation or retained terminal replay; no-store, no body"}
		}
		for status, codes := range map[string][]string{"400": {"invalid-request", "upload-invalid"}, "401": {"unauthorized"}, "403": {"forbidden"}, "409": {"pending", "stale", "server-change", "conversion-required", "acknowledgment-required"}, "429": {"rate-limited"}, "503": {"custody-unavailable", "provider-unavailable"}} {
			schema := closedOpenAPIObject([]string{"error"}, map[string]any{"error": map[string]any{"enum": codes}})
			if status == "403" {
				schema = map[string]any{"oneOf": []any{schema, ownerErrorBodyOpenAPI(stepUpRequiredCode)}}
			}
			responses[status] = map[string]any{"description": "Closed sanitized ADE onboarding refusal; early authentication may be bare", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
		}
		op := map[string]any{"summary": "Manage an ADE token", "description": "Requires fresh browser authority or an Owner- or Admin-issued agent credential. Browser step-up is requested before upload admission. An admitted upload refusal returns upload-invalid.", "security": []any{map[string]any{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": parameters, "responses": responses, "x-capability": "mdm.ade.manage"}
		if o.method == "post" {
			var schema map[string]any
			if o.request != "" {
				schema = ref(o.request)
			} else {
				schema = closedOpenAPIObject([]string{}, map[string]any{})
			}
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
		}
		paths["/api/v1/mdm/ade/onboarding"+o.suffix] = map[string]any{o.method: op}
	}
}
