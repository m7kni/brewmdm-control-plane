package httpapi

import adminapi "github.com/m7kni/brewmdm-control-plane/api"

// AddMDMConfigurationWithdrawalOpenAPI documents the single withdraw-from-all-
// targets route. Router composition calls it beside the other MDM additions.
func AddMDMConfigurationWithdrawalOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	addMDMDeadlineAcknowledgementSchemas(schemas)
	uuidString := map[string]any{"type": "string", "format": "uuid"}
	count := map[string]any{"type": "integer", "minimum": 0}
	schemas["MDMConfigurationWithdrawalRequest"] = map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"previewId", "setToken"},
		"properties": map[string]any{
			"previewId":                map[string]any{"type": "string", "format": "uuid", "description": "A cohort preview taken for this configuration; spent by the withdrawal."},
			"setToken":                 map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "The token the preview read returned for the exact target set. The withdrawal is refused when the set it finds differs."},
			"declarationId":            uuidString,
			"payloadIdentifier":        map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
			"deadlineAcknowledgements": map[string]any{"$ref": "#/components/schemas/MDMUpdateDeadlineAcknowledgements", "description": "Exact acknowledgements, with a reason each, of every update-deadline extension this withdrawal would cause. The 409 withdrawal-blocked-by-update-deadline response names them and the mutationFingerprint to bind them to; resubmit the same request with the same Idempotency-Key. The fingerprint covers the configuration, previewId and setToken, so an acknowledgement cannot be replayed onto another preview or target set. Requires a live Owner or Admin session or an issued live Owner or Admin agent grant."},
		},
		"oneOf": []any{map[string]any{"required": []string{"declarationId"}, "not": map[string]any{"required": []string{"payloadIdentifier"}}}, map[string]any{"required": []string{"payloadIdentifier"}, "not": map[string]any{"required": []string{"declarationId"}}}},
	}
	schemas["MDMConfigurationWithdrawalTargetOutcome"] = closedOpenAPIObject(
		[]string{"kind", "targetId"},
		map[string]any{
			"kind":       map[string]any{"type": "string", "enum": []string{"direct", "layer", "cohort"}},
			"targetId":   map[string]any{"type": "string", "format": "uuid", "description": "Enrolment for a direct or cohort target, assignment for a layer claim."},
			"workloadId": map[string]any{"type": "string", "format": "uuid", "description": "The workload of a cohort target; absent for direct and layer targets."},
		})
	schemas["MDMConfigurationWithdrawal"] = closedOpenAPIObject(
		[]string{"receiptId", "configurationKind", "configuration", "previewId", "publicationId", "previewedDevices", "withdrawn", "withdrawnAt"},
		map[string]any{
			"receiptId":         uuidString,
			"configurationKind": map[string]any{"type": "string", "enum": []string{"declaration", "profile"}},
			"configuration":     map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
			"previewId":         uuidString,
			"publicationId":     map[string]any{"anyOf": []any{uuidString, map[string]any{"type": "null"}}},
			"previewedDevices":  count,
			"withdrawn":         closedOpenAPIObject([]string{"direct", "layer", "cohort"}, map[string]any{"direct": count, "layer": count, "cohort": count}),
			"withdrawnAt":       map[string]any{"type": "string", "format": "date-time"},
			"targetOutcomes":    map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/MDMConfigurationWithdrawalTargetOutcome"}, "description": "One row per withdrawn assignment. This is server acceptance, not proof of device removal. Absent on older receipts or when no assignments were withdrawn."},
		})
	operation := map[string]any{
		"operationId": "withdrawMDMConfigurationFromAllTargets",
		"summary":     "Withdraw a configuration from every direct, layer and cohort target as one audited operation",
		"description": "Takes a declaration id or a profile PayloadIdentifier and a cohort preview. Under the target mutation lock it withdraws every direct assignment, layer claim and cohort grant of the configuration, writes one receipt and one audit event, and keeps the configuration and its revisions. A preview whose sources moved is refused with 409. A withdrawal that would move an enforced update deadline later is refused with 409 withdrawal-blocked-by-update-deadline unless it carries deadlineAcknowledgements. A replay with the same Idempotency-Key returns the stored result and withdraws nothing again. An issued Owner or Admin agent credential has its own key namespace and is linked to the receipt and audit; the request does not bypass target eligibility or protections on restricted profiles.",
		"security":    []any{map[string]any{"BrowserSessionCookie": []any{}, "BrowserCSRFCookie": []any{}}},
		"parameters": []any{
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMConfigurationWithdrawalRequest"}}}},
		"responses":   map[string]any{"200": pppcJSONResponse("Configuration withdrawn", "MDMConfigurationWithdrawal")},
	}
	describeMDMRouteFailures(operation, map[string]string{"400": "invalid-withdrawal-request", "401": "unauthorized", "403": "withdrawal-forbidden", "404": "withdrawal-not-found", "409": "withdrawal-preview-stale", "422": "withdrawal-idempotency-mismatch", "503": "withdrawal-unavailable"})
	narrowWithdrawalFailureCodes(operation, map[string][]string{
		"400": {"invalid-request", "invalid-withdrawal-request"},
		"403": {"withdrawal-forbidden", "withdrawal-removal-rights"},
		"409": {"withdrawal-preview-stale", "withdrawal-target-blocked", "withdrawal-layer-claim-cited", "withdrawal-too-large", "withdrawal-blocked-by-update-deadline", "withdrawal-code-owned"},
	})
	// The update-deadline refusal is the challenge to acknowledge: it names the
	// extensions and the mutation fingerprint to bind the approvals to.
	conflict := operation["responses"].(map[string]any)["409"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)
	conflict["deadlineExtensions"] = map[string]any{"type": "array", "maxItems": withdrawalDeadlineBound(), "items": map[string]any{"$ref": "#/components/schemas/MDMUpdateDeadlineExtension"}, "description": "Present with withdrawal-blocked-by-update-deadline: every extension to acknowledge."}
	conflict["deadlineMutationFingerprint"] = map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Present with withdrawal-blocked-by-update-deadline: the mutationFingerprint every acknowledgement must carry."}
	paths[MDMConfigurationWithdrawalPath] = map[string]any{"post": operation}

	schemas["MDMConfigurationWithdrawalPreview"] = closedOpenAPIObject(
		[]string{"configurationKind", "configuration", "devices", "targets", "setToken", "updateDeadlines"},
		map[string]any{
			"configurationKind": map[string]any{"type": "string", "enum": []string{"declaration", "profile"}},
			"configuration":     map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
			"devices":           count,
			"targets":           closedOpenAPIObject([]string{"direct", "layer", "cohort"}, map[string]any{"direct": count, "layer": count, "cohort": count}),
			"setToken":          map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"},
			"updateDeadlines":   map[string]any{"type": "array", "maxItems": withdrawalDeadlineBound(), "items": map[string]any{"$ref": "#/components/schemas/MDMUpdateDeadlineExtension"}, "description": "The update-deadline extensions this withdrawal would cause, one per device and target OS version. Empty when it causes none. Each needs an acknowledgement with a reason on the withdrawal."},
		})
	preview := map[string]any{
		"operationId": "previewMDMConfigurationWithdrawal",
		"summary":     "Read the exact target set a configuration withdrawal would remove",
		"description": "Returns the target count per kind, the distinct device count and a token over the exact set. It also names the update-deadline extensions the withdrawal would cause (updateDeadlines), which it will refuse until each is acknowledged. It changes nothing. Exactly one of declarationId and payloadIdentifier is required.",
		"security":    []any{map[string]any{"BrowserSessionCookie": []any{}, "BrowserCSRFCookie": []any{}}},
		"parameters": []any{
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			map[string]any{"name": "declarationId", "in": "query", "required": false, "schema": uuidString},
			map[string]any{"name": "payloadIdentifier", "in": "query", "required": false, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 1024}},
		},
		"responses": map[string]any{"200": pppcJSONResponse("Exact target set", "MDMConfigurationWithdrawalPreview")},
	}
	describeMDMRouteFailures(preview, map[string]string{"400": "invalid-withdrawal-request", "401": "unauthorized", "403": "withdrawal-forbidden", "404": "withdrawal-not-found", "409": "withdrawal-layer-claim-cited", "503": "withdrawal-unavailable"})
	narrowWithdrawalFailureCodes(preview, map[string][]string{"400": {"invalid-request", "invalid-withdrawal-request"}, "409": {"withdrawal-layer-claim-cited", "withdrawal-too-large", "withdrawal-target-blocked"}})
	paths[MDMConfigurationWithdrawalPreviewPath] = map[string]any{"get": preview}

	archive := waveSixBrowserOperation("Archive an unused configuration. Withdraw its targets first; revisions and delivery history are retained.", nil, nil, "204")
	archive["operationId"] = "archiveMDMConfiguration"
	archive["parameters"] = []any{
		map[string]any{"name": "kind", "in": "path", "required": true, "schema": map[string]any{"enum": []string{"declaration", "profile"}}},
		map[string]any{"name": "configurationId", "in": "path", "required": true, "schema": uuidString},
		map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
	}
	describeMDMRouteFailures(archive, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "archive-forbidden", "404": "archive-not-found", "409": "configuration-in-use", "503": "archive-unavailable"})
	narrowWithdrawalFailureCodes(archive, map[string][]string{"409": {"configuration-in-use", "archive-reload-required"}})
	paths[MDMConfigurationArchivePath] = map[string]any{"delete": archive}
}

// withdrawalDeadlineBound is the most acknowledgements a request may carry.
func withdrawalDeadlineBound() uint64 {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return 0
	}
	return limits.Targets * limits.Workloads
}

func narrowWithdrawalFailureCodes(operation map[string]any, codes map[string][]string) {
	for status, enum := range codes {
		response := operation["responses"].(map[string]any)[status].(map[string]any)
		schema := response["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		schema["properties"].(map[string]any)["error"] = map[string]any{"enum": enum}
	}
}
