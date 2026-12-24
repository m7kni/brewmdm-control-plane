package httpapi

import (
	"maps"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// readScopeRouteOperations records, from the mounted router, which GET accepts
// which read scope. The published contract is derived from the same walk that
// admission uses, so a route cannot be documented without being mounted.
type readScopeRouteOperations map[string]apitoken.Scope

func apiTokenRateLimitResponse() map[string]any {
	return map[string]any{
		"description": "Too Many Requests",
		"headers":     map[string]any{"Retry-After": map[string]any{"required": true, "schema": map[string]any{"type": "integer", "minimum": 1}}},
		"content":     map[string]any{"application/json": map[string]any{"schema": ownerErrorBodyOpenAPI("rate-limited")}},
	}
}

// addReadScopeOpenAPI is called only when the token service has read scopes
// enabled. It adds the exact scope marker, the bearer alternative, the scoped
// response projection and the 403 and 429 responses to exactly the mounted
// routes that accept a read scope, and widens the mintable scope vocabulary.
func addReadScopeOpenAPI(document map[string]any, operations readScopeRouteOperations) {
	paths, _ := document["paths"].(map[string]any)
	if paths == nil {
		return
	}
	_, schemas := openAPIComponents(document)
	scopeNames := make([]string, 0, len(apitoken.ReadScopes()))
	for _, scope := range apitoken.ReadScopes() {
		scopeNames = append(scopeNames, string(scope))
	}
	widenScopeEnums(schemas, scopeNames)
	widenMintRequest(paths, scopeNames)
	projections := scopedProjectionSchemas()
	for name, schema := range projections {
		schemas[name] = schema
	}
	bearer := map[string]any{"APITokenBearer": []string{}}
	retryAfter := apiTokenRateLimitResponse()
	for route, scope := range operations {
		projection, known := scopedProjectionName(route)
		if !known {
			// An unlisted route is left undocumented so the guard that compares
			// mounted and documented routes fails, rather than naming a wrong schema.
			continue
		}
		method, path, _ := strings.Cut(route, " ")
		item, _ := paths[path].(map[string]any)
		op, ok := item[strings.ToLower(method)].(map[string]any)
		if !ok {
			continue
		}
		item = maps.Clone(item)
		op = maps.Clone(op)
		item[strings.ToLower(method)] = op
		paths[path] = item
		op["x-brewmdm-required-token-scope"] = string(scope)
		op["x-brewmdm-token-scope-response"] = map[string]any{"$ref": "#/components/schemas/" + projection}
		switch modes := op["security"].(type) {
		case []map[string]any:
			if !slices.ContainsFunc(modes, func(mode map[string]any) bool { _, ok := mode["APITokenBearer"]; return ok }) {
				op["security"] = append(slices.Clone(modes), bearer)
			}
		case []any:
			if !slices.ContainsFunc(modes, func(mode any) bool { entry, _ := mode.(map[string]any); _, ok := entry["APITokenBearer"]; return ok }) {
				op["security"] = append(slices.Clone(modes), bearer)
			}
		case nil:
			op["security"] = []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}, bearer}
		}
		if responses, ok := op["responses"].(map[string]any); ok {
			responses = maps.Clone(responses)
			op["responses"] = responses
			if _, present := responses["403"]; !present {
				responses["403"] = map[string]any{"description": "Forbidden"}
			}
			responses["429"] = retryAfter
		}
	}
	document["x-brewmdm-read-scope-operations"] = maps.Clone(operations)
}

func widenScopeEnums(schemas map[string]any, names []string) {
	for _, schemaName := range []string{"APITokenV1", "APITokenAuditEventV1"} {
		schema, _ := schemas[schemaName].(map[string]any)
		properties, _ := schema["properties"].(map[string]any)
		scopes, _ := properties["scopes"].(map[string]any)
		items, _ := scopes["items"].(map[string]any)
		if enum, ok := items["enum"].([]string); ok {
			items["enum"] = append(slices.Clone(enum), names...)
		}
	}
}

// widenMintRequest adds the read-scope alternative to the POST mint request
// schema: a read set is all read scopes, never mixed with the legacy ones.
func widenMintRequest(paths map[string]any, names []string) {
	item, _ := paths["/api/v1/access/api-tokens"].(map[string]any)
	post, _ := item["post"].(map[string]any)
	body, _ := post["requestBody"].(map[string]any)
	content, _ := body["content"].(map[string]any)
	media, _ := content["application/json"].(map[string]any)
	schema, _ := media["schema"].(map[string]any)
	properties, _ := schema["properties"].(map[string]any)
	scopes, _ := properties["scopes"].(map[string]any)
	if alternatives, ok := scopes["oneOf"].([]any); ok {
		scopes["oneOf"] = append(slices.Clone(alternatives), map[string]any{"type": "array", "minItems": 1, "maxItems": 3, "uniqueItems": true, "items": map[string]any{"type": "string", "enum": names}})
	}
}

func scopedProjectionName(route string) (string, bool) {
	switch route {
	case "GET /api/v1/devices":
		return "ScopedDevicePageV1", true
	case "GET /api/v1/devices/{deviceId}":
		return "ScopedDeviceDetailV1", true
	case "GET /api/v1/inventory/homebrew/package-rollups":
		return "ScopedPackageRollupPageV1", true
	case "GET /api/v1/vulnerabilities/packages":
		return "ScopedFindingPageV1", true
	case "GET /api/v1/vulnerabilities/trend":
		return "ScopedFindingTrendV1", true
	case "GET /api/v1/devices/{deviceId}/effective-policy":
		return "ScopedPolicyExplanationV1", true
	default:
		return "", false
	}
}

func scriptReadinessOpenAPI() map[string]any {
	count := func(description string) map[string]any {
		return map[string]any{"type": "integer", "minimum": 0, "description": description}
	}
	properties := scopedScriptReadinessProperties()
	properties["runnerVersion"] = map[string]any{"type": []string{"string", "null"}}
	properties["waitingForRoom"] = count("Scripts left out of the Mac's signed work for now: they did not fit, or a value could not be read.")
	properties["waitingForUser"] = count("Scripts that wait for someone to sign in.")
	properties["clockBehind"] = map[string]any{"type": "boolean", "description": "Scripts wait because the Mac's clock moved backwards."}
	properties["droppedResults"] = count("Run results that the Mac could not keep.")
	properties["lastRefusal"] = map[string]any{"type": []string{"string", "null"}}
	return scriptReadinessOrNull(closedOpenAPIObject([]string{"state", "reportedAt", "runnerVersion", "waitingForRoom", "waitingForUser", "clockBehind", "droppedResults", "lastRefusal", "signingHold"}, properties))
}

func scopedScriptReadinessProperties() map[string]any {
	return map[string]any{
		"state": map[string]any{"type": "string", "enum": []string{
			ownerread.ScriptAgentUpdateNeeded, protocol.ScriptWorkV1TrustStateReady, protocol.ScriptWorkV1TrustStateServerAddressMissing,
			protocol.ScriptWorkV1TrustStateServerNotTrusted, protocol.ScriptWorkV1TrustStateIdentityUnavailable,
		}},
		"reportedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"signingHold": map[string]any{"type": []string{"string", "null"}, "enum": []any{policy.ScriptKeyUnknown, policy.ScriptKeyRetired, policy.ScriptKeyLost, nil},
			"description": "Why the server signs no scripts for this Mac, whatever its state. key-unknown: its script runner holds a policy signing key that this server does not have. key-retired: the server stopped using the key that the runner holds. key-lost: the key that the runner holds was replaced because the server could not open it, and it still does not open."},
	}
}

func scriptReadinessOrNull(readiness map[string]any) map[string]any {
	return map[string]any{
		"description": "Whether this Mac can run scripts. Device detail only; null for other platforms. A Mac in state agent-update-needed is sent no scripts until its agent is updated.",
		"oneOf":       []any{readiness, map[string]any{"type": "null"}},
	}
}

func scopedProjectionSchemas() map[string]any {
	str := map[string]any{"type": "string"}
	uuidString := map[string]any{"type": "string", "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	integer := map[string]any{"type": "integer", "minimum": 0}
	nullable := func(kind string, format string) map[string]any {
		schema := map[string]any{"type": []string{kind, "null"}}
		if format != "" {
			schema["format"] = format
		}
		return schema
	}
	object := func(properties map[string]any) map[string]any {
		required := make([]string, 0, len(properties))
		for key := range properties {
			required = append(required, key)
		}
		slices.Sort(required)
		return closedOpenAPIObject(required, properties)
	}
	array := func(items map[string]any) map[string]any { return map[string]any{"type": "array", "items": items} }
	liveness := object(map[string]any{"policyRevision": integer, "evaluatedAt": timestamp, "staleCutoff": timestamp})
	enrolment := map[string]any{"oneOf": []any{map[string]any{"type": "null"}, object(map[string]any{"status": str, "supervised": nullable("boolean", "")})}}
	item := map[string]any{"id": uuidString, "platform": str, "authorityStatus": str, "liveness": nullable("string", ""), "lastSeenAt": timestamp, "createdAt": timestamp, "revokedAt": nullable("string", "date-time"), "retiredAt": nullable("string", "date-time"), "mdmEnrolment": enrolment}
	detail := maps.Clone(item)
	detail["livenessEvaluation"] = map[string]any{"oneOf": []any{map[string]any{"type": "null"}, liveness}}
	detail["scriptReadiness"] = scriptReadinessOrNull(object(scopedScriptReadinessProperties()))
	detail["runtimeSurfaceStatus"] = map[string]any{"oneOf": []any{map[string]any{"type": "null"}, object(map[string]any{"state": str, "reportedAt": timestamp, "updatedAt": timestamp})}}
	detail["facts"] = map[string]any{"oneOf": []any{map[string]any{"type": "null"}, object(map[string]any{"collectedAt": timestamp, "acceptedAt": timestamp, "status": str, "osVersion": str, "osBuild": str, "modelIdentifier": nullable("string", ""), "marketingName": nullable("string", ""), "architecture": str})}}
	source := object(map[string]any{"policyRevision": integer, "selector": str})
	return map[string]any{
		"ScopedDevicePageV1":        object(map[string]any{"items": array(object(item)), "nextCursor": nullable("string", ""), "livenessEvaluation": liveness}),
		"ScopedDeviceDetailV1":      object(detail),
		"ScopedPackageRollupPageV1": object(map[string]any{"items": array(object(map[string]any{"kind": str, "identity": str, "devicesInstalled": integer, "outdatedDevices": integer, "installation": str, "asOf": timestamp, "dependencyCount": integer, "dependentCount": integer})), "truncated": map[string]any{"type": "boolean"}}),
		"ScopedFindingPageV1":       object(map[string]any{"items": array(object(map[string]any{"kind": str, "identity": str, "advisoryId": str, "severity": str, "severityVaries": map[string]any{"type": "boolean"}, "fixedVersion": nullable("string", ""), "source": str, "affectedDevices": integer, "packageAdvisories": integer, "packageAffectedDevices": integer, "assessmentIncomplete": map[string]any{"type": "boolean"}, "mappingConfidence": str, "epssScore": nullable("number", ""), "epssPercentile": nullable("number", ""), "knownExploited": nullable("boolean", ""), "exploitationAsOf": nullable("string", "date-time")})), "truncated": map[string]any{"type": "boolean"}}),
		"ScopedFindingTrendV1":      advisoryFindingTrendSchema(),
		"ScopedPolicyExplanationV1": object(map[string]any{"deviceId": uuidString, "baselineRevision": integer, "effectiveRevision": map[string]any{"type": []string{"integer", "null"}}, "lastAcknowledgedAt": nullable("string", "date-time"), "source": source, "entries": array(object(map[string]any{"path": str, "value": map[string]any{}, "source": source}))}),
	}
}
