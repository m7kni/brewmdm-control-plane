package httpapi

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// AddAPITokenOpenAPI adds the API token routes to the published OpenAPI
// document. It is separate from router construction and mounts no route.
func AddAPITokenOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["APITokenBearer"] = map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "BrewMDM API token"} // #nosec G101 -- OpenAPI authentication-scheme metadata, not a credential.
	browserSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	browserParameters := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	scopes := []string{"fleet-config:export", "fleet-config:plan", "fleet-config:apply", string(apitoken.AgentOperations), string(apitoken.AgentEnrolmentProfiles), string(apitoken.AgentDeviceSecrets), string(apitoken.AgentEnrolmentPreauthorizations)}
	nullableString := func(format string) map[string]any {
		return map[string]any{"type": []string{"string", "null"}, "format": format}
	}
	preauthorizationGrant := closedOpenAPIObject([]string{"targetGroupId", "endpointUpdateVariant", "placement", "maximumLifetimeSeconds"}, map[string]any{
		"targetGroupId":          map[string]any{"type": "string", "format": "uuid"},
		"endpointUpdateVariant":  map[string]any{"type": "string", "enum": []string{"test", "production"}},
		"placement":              map[string]any{"oneOf": []map[string]any{{"type": "string", "minLength": 1, "maxLength": 256}, {"type": "null"}}},
		"maximumLifetimeSeconds": map[string]any{"type": "integer", "minimum": apitoken.PreauthorizationGrantMinimumLifetimeSeconds, "maximum": apitoken.PreauthorizationGrantMaximumLifetimeSeconds},
	})
	schemas["APITokenPreauthorizationGrantV1"] = preauthorizationGrant
	token := closedOpenAPIObject([]string{"id", "name", "scopes", "createdByUserId", "createdAt", "expiresAt", "lastUsedAt", "revokedAt", "revokedByUserId", "canRotate"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"scopes":          map[string]any{"type": "array", "minItems": 1, "maxItems": 4, "uniqueItems": true, "items": map[string]any{"type": "string", "enum": scopes}},
		"createdByUserId": map[string]any{"type": "string", "format": "uuid"}, "createdAt": map[string]any{"type": "string", "format": "date-time"}, "expiresAt": map[string]any{"type": "string", "format": "date-time"},
		"lastUsedAt": nullableString("date-time"), "revokedAt": nullableString("date-time"), "revokedByUserId": nullableString("uuid"),
		"revokedByName":         map[string]any{"type": "string", "description": "Current directory display name of the revoker, if known and the browser can read Access."},
		"canRotate":             map[string]any{"type": "boolean", "description": "Whether the caller may rotate this active token. An agent credential may rotate a token with an opt-in permission only if it is that token. Rotation still requires fresh mint authority for its scopes."},
		"preauthorizationGrant": map[string]any{"$ref": "#/components/schemas/APITokenPreauthorizationGrantV1"},
	})
	schemas["APITokenV1"] = token
	auditEvent := closedOpenAPIObject([]string{"id", "operation", "actorKind", "actorUserId", "actorTokenId", "actorScimCredentialId", "subjectTokenId", "scopes", "occurredAt"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "operation": map[string]any{"type": "string", "enum": []string{"mint", "use", "revoke", "rotate"}},
		"resourceId": map[string]any{"type": "string", "format": "uuid"}, "actorKind": map[string]any{"type": "string", "enum": []string{"browser-user", "api-token", "scim-credential"}}, "actorUserId": nullableString("uuid"), "actorTokenId": nullableString("uuid"), "actorScimCredentialId": nullableString("uuid"),
		"requestOperation": map[string]any{"type": "string"}, "domainEventIds": map[string]any{"type": "array", "items": map[string]any{"type": "string", "format": "uuid"}},
		"subjectTokenId": map[string]any{"type": "string", "format": "uuid"}, "scopes": map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "items": map[string]any{"type": "string", "enum": scopes}},
		"occurredAt": map[string]any{"type": "string", "format": "date-time"},
	})
	schemas["APITokenAuditEventV1"] = auditEvent
	agentScopes := map[string]any{
		"type": "array", "minItems": 1, "maxItems": 4, "uniqueItems": true,
		"contains":    map[string]any{"const": string(apitoken.AgentOperations)},
		"items":       map[string]any{"type": "string", "enum": scopes[3:]},
		"description": "An agent credential requires agent:operations and a fleet-wide Owner or Admin issuer. Only a confirmed browser session can grant opt-ins. An Owner or Admin with device-secrets.reveal can grant agent:device-secrets. Only an Owner or Admin with the required capability can grant agent:enrolment-profiles for enrolment profile issuance or agent:enrolment-preauthorizations for bounded single-use enrolment pre-authorisations. The latter requires preauthorizationGrant.",
	}
	fleetScopes := map[string]any{"type": "array", "minItems": 1, "maxItems": 3, "uniqueItems": true, "items": map[string]any{"type": "string", "enum": scopes[:3]}}
	mint := closedOpenAPIObject([]string{"name", "scopes", "expiresAt"}, map[string]any{
		"name":                  map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"scopes":                map[string]any{"oneOf": []any{agentScopes, fleetScopes}},
		"expiresAt":             map[string]any{"type": "string", "format": "date-time"},
		"preauthorizationGrant": map[string]any{"$ref": "#/components/schemas/APITokenPreauthorizationGrantV1"},
	})
	paths["/api/v1/access/api-tokens"] = map[string]any{
		"get":  map[string]any{"summary": "List API tokens without bearer material", "security": browserSecurity, "parameters": browserParameters, "responses": map[string]any{"200": map[string]any{"description": "API tokens", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": token}})}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service Unavailable"}}},
		"post": map[string]any{"summary": "Issue an API token or agent credential", "description": "Requires fleet-wide access.mutate and the capability for each requested scope. Issuing an agent credential requires a fleet-wide Owner or Admin and the agent:operations scope. A browser session confirms in place. A confirmed Owner or Admin session with device-secrets.reveal can add agent:device-secrets. Only a confirmed Owner or Admin session with the required capability can add agent:enrolment-profiles or agent:enrolment-preauthorizations. The latter also requires preauthorizationGrant. An agent credential of a fleet-wide Owner or Admin can issue a new token for the same person, but cannot pass on any opt-ins or give the new token a later expiry than its own. Revoking the issuing credential does not revoke tokens it issued. The token audit events name it as the issuer.", "security": browserSecurity, "parameters": append(browserParameters, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}}), "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": mint}}}, "responses": map[string]any{"201": map[string]any{"description": "Minted token; secret is returned once", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"token", "secret"}, map[string]any{"token": token, "secret": map[string]any{"type": "string", "writeOnly": true}})}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Not Found"}, "503": map[string]any{"description": "Service Unavailable"}}},
	}
	paths["/api/v1/access/api-tokens/{tokenId}"] = map[string]any{"delete": map[string]any{
		"summary":     "Revoke an API token or agent credential",
		"description": "Requires fleet-wide access.mutate and, to revoke an agent credential, the Owner or Admin role. An agent credential of a fleet-wide Owner or Admin may revoke any token its issuer can, including itself. No step-up is required. The console asks for confirmation before submitting.",
		"security":    browserSecurity,
		"parameters":  append(browserParameters, map[string]any{"name": "tokenId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}),
		"responses":   map[string]any{"204": map[string]any{"description": "Revoked"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Not Found"}, "503": map[string]any{"description": "Service Unavailable"}},
	}}
	rotation := closedOpenAPIObject([]string{"token", "secret", "previousExpiresAt"}, map[string]any{
		"token": token, "secret": map[string]any{"type": "string", "writeOnly": true},
		"previousExpiresAt": map[string]any{"type": "string", "format": "date-time"},
	})
	paths["/api/v1/access/api-tokens/{tokenId}/rotate"] = map[string]any{"post": map[string]any{
		"summary":     "Rotate an API token as its issuer",
		"description": "Requires the issuer's current mint authority for the stored scopes. A browser session confirms in place. An agent credential of a fleet-wide Owner or Admin may call this route for a token issued by the same person. The replacement then cannot expire after the calling credential. A token with an opt-in agent permission can be rotated by its issuer in the browser or by the token itself. Takes no request body. The replacement keeps the name and scopes. The old token retains its earlier expiry or at most one day of overlap, and can be revoked sooner.",
		"security":    browserSecurity,
		"parameters": append(browserParameters,
			map[string]any{"name": "tokenId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}}),
		"responses": map[string]any{
			"201": map[string]any{"description": "Replacement token; secret is returned once", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": rotation}}},
			"400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden; confirm in place if step-up is required"}, "404": map[string]any{"description": "Not Found"},
			"409": map[string]any{"description": "Token is no longer eligible for rotation"}, "503": map[string]any{"description": "Service Unavailable"},
		},
	}}
	paths["/api/v1/access/api-token-audit-events"] = map[string]any{"get": map[string]any{"summary": "List recent API token audit events", "security": browserSecurity, "parameters": browserParameters, "responses": map[string]any{"200": map[string]any{"description": "Recent API token audit events", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "maxItems": 100, "items": auditEvent}})}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service Unavailable"}}}}
	addBrowserSessionPaths(document, paths)
}

// addAgentOperationsOpenAPI describes the same mounted endpoints used for
// admission. Browser-only parameters can be shared by multiple operations.
func addAgentOperationsOpenAPI(document map[string]any, operations map[string]authz.Capability, grants ...map[string]apitoken.Scope) {
	document["x-agent-credential-operations"] = operations
	_, schemas := openAPIComponents(document)
	// Admission sends the full writeFailure body. A handler can use the
	// same status with fewer fields (for example, writeReportHTTPError).
	// Keep additional fields open for operation-specific details.
	schemas["AgentOperationError"] = map[string]any{
		"type": "object", "required": []string{"error"},
		"description": "A credential refusal includes cause, retryable and requestId. The operation itself can return just error or include more details.",
		"properties": map[string]any{
			"error":     map[string]any{"type": "string", "minLength": 1},
			"cause":     map[string]any{"type": "string"},
			"requestId": map[string]any{"type": "string"},
			"retryable": map[string]any{"type": "boolean"},
			"parameter": map[string]any{"type": "string"},
		},
	}
	paths := document["paths"].(map[string]any)
	for route, capability := range operations {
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
		op["x-agent-credential-capability"] = string(capability)
		if responses, ok := op["responses"].(map[string]any); ok {
			responses = maps.Clone(responses)
			addAgentRefusalResponses(responses)
			responses["429"] = agentRateLimitResponse(responses["429"])
			op["responses"] = responses
		}
		for _, byRoute := range grants {
			if grant, ok := byRoute[route]; ok {
				op["x-agent-credential-grant"] = string(grant)
			}
		}
		bearer := map[string]any{"APITokenBearer": []string{}}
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
		switch params := op["parameters"].(type) {
		case []map[string]any:
			parameters := slices.Clone(params)
			for i, param := range parameters {
				parameters[i] = agentHeaderParameter(param)
			}
			op["parameters"] = parameters
		case []any:
			parameters := slices.Clone(params)
			for i, param := range parameters {
				if p, ok := param.(map[string]any); ok {
					parameters[i] = agentHeaderParameter(p)
				}
			}
			op["parameters"] = parameters
		}
	}
}

// serveAgentOperation and writeAgentAdmissionFailure can refuse a request
// before dispatch. Only fill holes. Leave a handler's typed response intact
// and clone description-only entries which can be shared with other routes.
func addAgentRefusalResponses(responses map[string]any) {
	for _, status := range []string{"400", "401", "403", "409", "503"} {
		response, ok := responses[status].(map[string]any)
		if !ok {
			response = map[string]any{"description": http.StatusText(statusCodeFromOpenAPIKey(status))}
		} else {
			if response["content"] != nil || response["$ref"] != nil {
				continue
			}
			response = maps.Clone(response)
		}
		response["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AgentOperationError"}}}
		responses[status] = response
	}
}

// The credential budget can refuse a request before the operation runs.
// Preserve the operation's own limits (for example, a busy package import).
// A route-specific limit can omit Retry-After even though admission sets it.
func agentRateLimitResponse(existing any) map[string]any {
	previous, ok := existing.(map[string]any)
	if !ok {
		return apiTokenRateLimitResponse()
	}
	response := maps.Clone(previous)
	headers, _ := previous["headers"].(map[string]any)
	if _, ok := headers["Retry-After"]; !ok {
		merged := maps.Clone(headers)
		if merged == nil {
			merged = map[string]any{}
		}
		merged["Retry-After"] = map[string]any{"schema": map[string]any{"type": "integer", "minimum": 1}}
		response["headers"] = merged
		// The operation can return a different error body for the same
		// status. Both schemas may accept a rate-limited error.
		content, _ := previous["content"].(map[string]any)
		media, _ := content["application/json"].(map[string]any)
		if schema, ok := media["schema"]; ok {
			content = maps.Clone(content)
			media = maps.Clone(media)
			media["schema"] = map[string]any{"anyOf": []any{schema, ownerErrorBodyOpenAPI("rate-limited")}}
			content["application/json"] = media
			response["content"] = content
		}
	}
	if _, ok := previous["content"]; !ok {
		response["content"] = apiTokenRateLimitResponse()["content"]
	}
	return response
}

func agentHeaderParameter(param map[string]any) map[string]any {
	if param["in"] != "header" || param["required"] != true {
		return param
	}
	switch param["name"] {
	case "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token":
		header := maps.Clone(param)
		header["required"] = false
		header["x-required-with-browser-session"] = true
		return header
	default:
		return param
	}
}
