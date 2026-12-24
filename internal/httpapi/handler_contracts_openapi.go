package httpapi

import (
	"maps"
	"net/http"
	"slices"
	"strings"
)

// Amend only operations published by this composition. Some builders reuse
// the same path item, operation and response maps across several methods.
type operationPaths map[string]any

func (paths operationPaths) edit(route string) map[string]any {
	method, path, _ := strings.Cut(route, " ")
	method = strings.ToLower(method)
	item, _ := paths[path].(map[string]any)
	op, _ := item[method].(map[string]any)
	if op == nil {
		return nil
	}
	item, op = maps.Clone(item), maps.Clone(op)
	responses, _ := op["responses"].(map[string]any)
	op["responses"] = maps.Clone(responses)
	item[method] = op
	paths[path] = item
	return op
}

func (paths operationPaths) addStatus(code string, routes ...string) {
	for _, route := range routes {
		op := paths.edit(route)
		if op == nil {
			continue
		}
		responses := op["responses"].(map[string]any)
		if responses[code] == nil {
			responses[code] = map[string]any{"description": http.StatusText(statusCodeFromOpenAPIKey(code))}
		}
	}
}

func (paths operationPaths) parameter(param map[string]any, routes ...string) {
	for _, route := range routes {
		op := paths.edit(route)
		if op == nil {
			continue
		}
		switch params := op["parameters"].(type) {
		case nil:
			op["parameters"] = []map[string]any{param}
		case []map[string]any:
			op["parameters"] = append(slices.Clone(params), param)
		case []any:
			op["parameters"] = append(slices.Clone(params), param)
		}
	}
}

func addHandlerContracts(document map[string]any) {
	paths := operationPaths(document["paths"].(map[string]any))
	// The failure writers handle several operations. Only include codes the
	// underlying service can return, e.g. a missing revision but no missing list.
	paths.addStatus("204",
		"PUT /scim/v2/Users/{id}",
	)
	paths.addStatus("400",
		"GET /api/v1/agent/commands",
	)
	paths.addStatus("403",
		"GET /agent/v1/endpoint-update/packages/{manifestId}",
		"POST /agent/v1/catalogue/query",
		"POST /agent/v1/catalogue/requests",
		"POST /agent/v1/catalogue/self-installs",
	)
	paths.addStatus("404",
		"DELETE /api/v1/device-groups/{groupId}/diagnostics-levels",
		"DELETE /api/v1/report-schedules/{scheduleId}",
		"DELETE /scim/v2/Users/{id}",
		"GET /api/v1/device-groups/{groupId}",
		"GET /api/v1/device-groups/{groupId}/revisions/{revision}",
		"GET /api/v1/device-groups/{groupId}/rule",
		"GET /api/v1/devices/{deviceId}/compliance/homebrew/history",
		"GET /api/v1/devices/{deviceId}/custodians",
		"GET /api/v1/devices/{deviceId}/inventory/homebrew/history",
		"GET /api/v1/devices/{deviceId}/inventory/homebrew/history/diff",
		"GET /api/v1/devices/{deviceId}/notes",
		"GET /api/v1/devices/{deviceId}/packages/adoption",
		"GET /api/v1/devices/{deviceId}/timeline",
		"GET /api/v1/endpoint-secrets/{secretId}",
		"GET /api/v1/inventory/homebrew/package-rollups/detail",
		"GET /api/v1/mdm/enrolments/{enrolmentId}/operator-metadata",
		"GET /scim/v2/Groups/{id}",
		"GET /scim/v2/Users/{id}",
		"PATCH /scim/v2/Groups/{id}",
		"PATCH /scim/v2/Users/{id}",
		"POST /agent/v1/enrollment/claims",
		"POST /agent/v1/scripts/results",
		"POST /api/v1/catalogue/requests/{requestId}/approve",
		"POST /api/v1/catalogue/requests/{requestId}/rebase",
		"POST /api/v1/catalogue/requests/{requestId}/reject",
		"POST /api/v1/catalogue/requests/{requestId}/withdraw",
		"POST /api/v1/device-groups/{groupId}/app-removals",
		"POST /api/v1/device-groups/{groupId}/revisions",
		"POST /api/v1/device-groups/{groupId}/rule",
		"POST /api/v1/device-groups/{groupId}/rule/evaluate",
		"POST /api/v1/devices/{deviceId}/custodians",
		"POST /api/v1/devices/{deviceId}/directory",
		"POST /api/v1/devices/{deviceId}/notes",
		"POST /api/v1/devices/{deviceId}/notes/search",
		"POST /api/v1/devices/{deviceId}/notes/{noteId}/redact",
		"POST /api/v1/devices/{deviceId}/notes/{noteId}/supersede",
		"POST /api/v1/endpoint-secrets/{secretId}/rotate",
		"POST /api/v1/mdm/enrolments/{enrolmentId}/operator-metadata/details",
		"POST /api/v1/mdm/enrolments/{enrolmentId}/operator-metadata/directory",
		"POST /scim/v2/Users",
		"PUT /api/v1/device-groups/{groupId}/diagnostics-levels",
		"PUT /api/v1/devices/{deviceId}/diagnostics-levels",
		"PUT /scim/v2/Users/{id}",
	)
	paths.addStatus("409",
		"GET /agent/v1/app-reporting/definition-files/scope",
		"GET /agent/v1/app-reporting/scope",
	)
	paths.addStatus("422",
		"POST /api/v1/mdm/enrolments/{enrolmentId}/operator-metadata/directory",
	)
	paths.addStatus("429",
		"POST /agent/v1/catalogue/requests",
		"POST /agent/v1/catalogue/self-installs",
	)
	paths.addStatus("503",
		"GET /api/v1/agent/commands",
		"GET /api/v1/openapi.json",
		"GET /readyz",
		"POST /api/v1/agent/commands",
	)
	paths.parameter(idempotencyKeyOpenAPIParameter(),
		"DELETE /api/v1/report-schedules/{scheduleId}",
		"POST /agent/v1/authentication/session",
		"POST /agent/v1/catalogue/managed-items/requests",
		"POST /agent/v1/catalogue/requests",
		"POST /agent/v1/catalogue/self-installs",
		"POST /api/v1/brewfiles/{brewfileId}/activate",
		"POST /api/v1/catalogue/requests",
		"POST /api/v1/catalogue/requests/{requestId}/approve",
		"POST /api/v1/catalogue/requests/{requestId}/rebase",
		"POST /api/v1/catalogue/requests/{requestId}/reject",
		"POST /api/v1/catalogue/requests/{requestId}/withdraw",
		"POST /api/v1/conformance/remediate",
		"POST /api/v1/device-details/import",
		"POST /api/v1/device-enrollment/claims/{claimId}/approve",
		"POST /api/v1/device-enrollment/claims/{claimId}/reject",
		"POST /api/v1/devices/{deviceId}/custodians",
		"POST /api/v1/devices/{deviceId}/directory",
		"POST /api/v1/devices/{deviceId}/notes",
		"POST /api/v1/devices/{deviceId}/notes/{noteId}/redact",
		"POST /api/v1/devices/{deviceId}/notes/{noteId}/supersede",
		"POST /api/v1/mdm/update-latest/{role}/groups/{groupKey}/major-withdrawals",
		"POST /api/v1/mdm/update-latest/{role}/groups/{groupKey}/publications",
		"POST /api/v1/operations",
		"POST /api/v1/operations/{operationId}/cancel",
		"POST /api/v1/policy/terms/activate",
		"POST /api/v1/policy/version-ceilings/activate",
		"POST /api/v1/report-schedules",
		"PUT /api/v1/mdm/inactive-retirement/settings",
		"PUT /api/v1/mdm/update-latest/{role}",
		"PUT /api/v1/report-schedules/{scheduleId}",
	)
	paths.parameter(map[string]any{"in": "header", "name": "Content-Digest", "required": false, "schema": map[string]any{"type": "string"}, "description": "Optional SHA-256 digest of the uploaded package."}, "POST /api/v1/mdm/package-catalogue/items/inspection")
	for _, route := range []string{"POST /agent/v1/enrollment/claims", "POST /api/v1/fleet-config/git-webhook", "POST /app/v1/session"} {
		op := paths.edit(route)
		if op == nil {
			continue
		}
		responses := op["responses"].(map[string]any)
		refusal := maps.Clone(responses["429"].(map[string]any))
		headers, _ := refusal["headers"].(map[string]any)
		headers = maps.Clone(headers)
		if headers == nil {
			headers = map[string]any{}
		}
		headers["Retry-After"] = map[string]any{"description": "Seconds to wait before retrying.", "schema": map[string]any{"type": "integer", "minimum": 1}}
		refusal["headers"] = headers
		responses["429"] = refusal
	}
	addHandlerErrors(document, paths)
	addHandlerResults(paths)
}

func responseContent(media string, schema any) map[string]any {
	return map[string]any{media: map[string]any{"schema": schema}}
}

// Description-only responses predate typed error bodies. Preserve narrower
// schemas, references and headers already supplied by the feature builders.
func addHandlerErrors(document map[string]any, paths operationPaths) {
	_, schemas := openAPIComponents(document)
	str := map[string]any{"type": "string"}
	schemas["OperationFailure"] = map[string]any{"type": "object", "required": []string{"error"}, "properties": map[string]any{
		"error": str, "cause": str, "parameter": str, "requestId": str, "retryable": map[string]any{"type": "boolean"}, "reason": str,
	}}
	for path, raw := range paths {
		item, _ := raw.(map[string]any)
		for method, entry := range item {
			op, _ := entry.(map[string]any)
			responses, _ := op["responses"].(map[string]any)
			if method == "head" || responses == nil {
				continue
			}
			var updated map[string]any
			for code, rawResponse := range responses {
				response, _ := rawResponse.(map[string]any)
				if response == nil || response["content"] != nil || response["$ref"] != nil || code == "405" || (!strings.HasPrefix(code, "4") && code != "503") {
					continue
				}
				if path == "/readyz" {
					continue
				}
				if updated == nil {
					updated = paths.edit(method + " " + path)["responses"].(map[string]any)
				}
				result := maps.Clone(response)
				media := "application/json"
				schema := map[string]any{"$ref": "#/components/schemas/OperationFailure"}
				switch {
				case strings.HasPrefix(path, "/scim/v2/"):
					media = "application/scim+json"
					schema = closedOpenAPIObject([]string{"schemas", "status", "detail"}, map[string]any{"schemas": map[string]any{"type": "array", "items": str}, "status": map[string]any{"const": code}, "detail": str, "scimType": str})
				case code == "404" && (path == "/agent/v1/enrollment/reader-selection" || path == "/agent/v1/enrollment/claims" || path == "/agent/v1/scripts/results"):
					media, schema = "text/plain", str
				case path == "/api/v1/mcp" && code == "400":
					rpc := closedOpenAPIObject([]string{"jsonrpc", "id", "error"}, map[string]any{"jsonrpc": map[string]any{"const": "2.0"}, "id": map[string]any{"type": []string{"integer", "string", "null"}}, "error": closedOpenAPIObject([]string{"code", "message"}, map[string]any{"code": map[string]any{"type": "integer"}, "message": str})})
					schema = map[string]any{"oneOf": []any{schema, rpc}}
				case strings.HasPrefix(path, "/app/v1/"):
					schema = closedOpenAPIObject([]string{"schemaVersion", "error"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "error": str})
				}
				result["content"] = responseContent(media, schema)
				updated[code] = result
			}
		}
	}
}
