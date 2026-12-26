package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/endpoint"

// addPreauthorizedEnrollmentOpenAPI describes the optional Owner surface. The
// route adapter and this document deliberately share the same literal paths;
// composition is the only switch which makes the paths visible.
func addPreauthorizedEnrollmentOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	uuid := map[string]any{"type": "string", "format": "uuid"}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []map[string]any{schema, {"type": "null"}}}
	}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": 256}
	uses := map[string]any{"type": "integer", "minimum": 1, "maximum": endpoint.PreauthorizedEnrollmentMaximumReusableUses}
	preauth := closedOpenAPIObject([]string{
		"id", "mintBatchId", "batchSize", "platform", "deviceIdentityCustody", "endpointUpdateVariant", "placement", "targetGroupId", "targetGroupName", "expiresAt",
		"state", "generation", "maximumUses", "useCount", "boundDeviceKeyFingerprint", "reservedAt",
		"consumedAt", "revokedAt", "expiredAt", "createdAt",
	}, map[string]any{
		"id":                        uuid,
		"mintBatchId":               uuid,
		"batchSize":                 map[string]any{"type": "integer", "minimum": 1},
		"platform":                  openAPIEnrollmentPlatform(),
		"deviceIdentityCustody":     openAPIEnrollmentCustody(),
		"endpointUpdateVariant":     map[string]any{"type": "string", "enum": []string{"test", "production"}},
		"placement":                 nullable(text),
		"targetGroupId":             uuid,
		"targetGroupName":           map[string]any{"type": "string", "minLength": 1},
		"expiresAt":                 dateTime,
		"state":                     map[string]any{"type": "string", "enum": []string{"active", "reserved", "consumed", "revoked", "expired"}},
		"generation":                map[string]any{"type": "integer", "minimum": 1},
		"maximumUses":               uses,
		"useCount":                  map[string]any{"type": "integer", "minimum": 0, "maximum": endpoint.PreauthorizedEnrollmentMaximumReusableUses},
		"boundDeviceKeyFingerprint": nullable(map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}),
		"reservedAt":                nullable(dateTime),
		"consumedAt":                nullable(dateTime),
		"revokedAt":                 nullable(dateTime),
		"expiredAt":                 nullable(dateTime),
		"createdAt":                 dateTime,
	})
	mintItem := closedOpenAPIObject([]string{
		"id", "instanceId", "capability", "platform", "deviceIdentityCustody", "endpointUpdateVariant", "placement", "targetGroupId",
		"expiresAt", "state", "maximumUses", "useCount", "createdAt",
	}, map[string]any{
		"id":                    uuid,
		"instanceId":            map[string]any{"type": "string", "format": "uuid", "description": "The persisted instance ID bound to this authorization."},
		"capability":            map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"},
		"platform":              openAPIEnrollmentPlatform(),
		"deviceIdentityCustody": openAPIEnrollmentCustody(),
		"endpointUpdateVariant": map[string]any{"type": "string", "enum": []string{"test", "production"}},
		"placement":             nullable(text),
		"targetGroupId":         uuid,
		"expiresAt":             dateTime,
		"state":                 map[string]any{"const": "active"},
		"maximumUses":           uses,
		"useCount":              map[string]any{"type": "integer", "const": 0},
		"createdAt":             dateTime,
	})
	mintRequest := closedOpenAPIObject([]string{"count", "endpointUpdateVariant", "placement", "targetGroupId", "expiresAt"}, map[string]any{
		"count":                 map[string]any{"type": "integer", "minimum": 1, "maximum": 500},
		"endpointUpdateVariant": map[string]any{"type": "string", "enum": []string{"test", "production"}},
		"placement":             nullable(text),
		"targetGroupId":         uuid,
		"expiresAt":             dateTime,
		"platform":              map[string]any{"type": "string", "enum": []string{"macos", "linux"}, "default": "macos", "description": "The one platform whose devices may use the authorizations."},
		"maximumUses":           map[string]any{"type": "integer", "minimum": 1, "maximum": endpoint.PreauthorizedEnrollmentMaximumReusableUses, "default": 1, "description": "How many devices each authorization may enrol. Above 1 it is a reusable enrolment token, which may last up to one year; a one-use authorization lasts at most one day."},
	})
	mintResponse := closedOpenAPIObject([]string{"schemaVersion", "authorizations"}, map[string]any{
		"schemaVersion":  map[string]any{"const": 1},
		"authorizations": map[string]any{"type": "array", "minItems": 1, "maxItems": 500, "items": mintItem},
	})
	listResponse := closedOpenAPIObject([]string{"schemaVersion", "items", "nextAuthorizationId", "total"}, map[string]any{
		"schemaVersion":       map[string]any{"const": 1},
		"items":               map[string]any{"type": "array", "maxItems": 500, "items": preauth},
		"nextAuthorizationId": nullable(uuid),
		"total":               map[string]any{"type": "integer", "minimum": 0},
	})
	revokeResponse := closedOpenAPIObject([]string{"schemaVersion", "authorization"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1},
		"authorization": closedOpenAPIObject([]string{"id", "state", "generation", "revokedAt", "useCount", "alreadyRevoked"}, map[string]any{
			"id": uuid, "state": map[string]any{"const": "revoked"}, "generation": map[string]any{"type": "integer", "minimum": 1},
			"revokedAt": dateTime, "useCount": map[string]any{"type": "integer", "const": 0},
			"alreadyRevoked": map[string]any{"type": "boolean", "description": "True when the locked authorization was already revoked before this request."},
		}),
	})
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}
	origin := map[string]any{"name": "Origin", "in": "header", "required": true, "description": "The configured canonical HTTPS origin.", "schema": map[string]any{"type": "string", "format": "uri"}}
	listOrigin := map[string]any{"name": "Origin", "in": "header", "required": false, "description": "When present, exactly the configured canonical HTTPS origin. Same-origin browser GET requests may omit this header.", "schema": map[string]any{"type": "string", "format": "uri"}}
	fetchSite := map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}
	fetchMode := map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}
	contentEncoding := map[string]any{"name": "Content-Encoding", "in": "header", "required": false, "description": "Rejected when present.", "schema": map[string]any{"type": "string"}}
	idempotencyKey := map[string]any{"name": "Idempotency-Key", "in": "header", "required": false, "description": "Rejected when present.", "schema": map[string]any{"type": "string"}}
	contentTypeRequired := map[string]any{"name": "Content-Type", "in": "header", "required": true, "description": "Exactly application/json.", "schema": map[string]any{"const": "application/json"}}
	contentTypeRejected := map[string]any{"name": "Content-Type", "in": "header", "required": false, "description": "Rejected when present.", "schema": map[string]any{"type": "string"}}
	noStore := func(description string, schema map[string]any) map[string]any {
		response := map[string]any{"description": description, "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}}
		if schema != nil {
			response["content"] = map[string]any{"application/json": map[string]any{"schema": schema}}
		}
		return response
	}
	errResponse := func(description string) map[string]any {
		return noStore(description, closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
			"error": map[string]any{"type": "string"}, "cause": map[string]any{"type": "string"},
			"retryable": map[string]any{"type": "boolean"}, "requestId": map[string]any{"type": "string"},
			"parameter": map[string]any{"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9]*$"},
		}))
	}
	responses := func(success int, schema map[string]any, statuses ...int) map[string]any {
		result := map[string]any{statusText(success): noStore(statusText(success), schema)}
		for _, status := range statuses {
			result[statusText(status)] = errResponse(statusText(status))
		}
		return result
	}
	// Keep the component names stable for clients and tests that generate from
	// the document rather than scraping route implementation details.
	schemas["PreauthorizedEnrollmentMintRequest"] = mintRequest
	schemas["PreauthorizedEnrollmentMintAuthorization"] = mintItem
	schemas["PreauthorizedEnrollmentAuthorization"] = preauth
	schemas["PreauthorizedEnrollmentMintResponse"] = mintResponse
	schemas["PreauthorizedEnrollmentListResponse"] = listResponse
	schemas["PreauthorizedEnrollmentRevokeResponse"] = revokeResponse

	paths["/api/v1/device-enrollment/preauthorizations"] = map[string]any{
		"post": map[string]any{
			"summary":     "Mint pre-authorized enrollment capabilities",
			"description": "An Owner or Admin browser session may mint one-use or reusable pre-authorized enrollment capabilities. An agent credential may call this route only when its issuer gave it the agent:enrolment-preauthorizations scope at mint; each agent call must request count 1, maximumUses 1 and platform macos, matching the credential's fixed target group, endpoint update variant and placement, and expiring within both the grant's maximum lifetime and the credential's expiry.",
			"security":    security,
			"parameters":  []map[string]any{origin, fetchSite, fetchMode, csrf, contentTypeRequired, contentEncoding},
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/PreauthorizedEnrollmentMintRequest"}}}},
			"responses":   responses(201, map[string]any{"$ref": "#/components/schemas/PreauthorizedEnrollmentMintResponse"}, 400, 401, 403, 404, 503),
		},
		"get": map[string]any{
			"summary": "List pre-authorized enrollment capabilities", "security": security,
			"parameters": []map[string]any{listOrigin, fetchSite, fetchMode, csrf, contentTypeRejected, contentEncoding, idempotencyKey, {"name": "limit", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 500}}, {"name": "afterAuthorizationId", "in": "query", "required": false, "schema": uuid}, {"name": "state", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"active", "reserved", "consumed", "revoked", "expired"}}}, {"name": "targetGroupId", "in": "query", "required": false, "schema": uuid}},
			"responses":  responses(200, map[string]any{"$ref": "#/components/schemas/PreauthorizedEnrollmentListResponse"}, 400, 401, 403, 503),
		},
		"head": map[string]any{"description": "HEAD is not supported", "responses": map[string]any{"405": errResponse("Method Not Allowed")}},
	}
	paths["/api/v1/device-enrollment/preauthorizations/{authorizationId}/revoke"] = map[string]any{
		"post": map[string]any{
			"summary": "Revoke a pre-authorized enrollment capability", "security": security,
			"parameters":  []map[string]any{{"name": "authorizationId", "in": "path", "required": true, "schema": uuid}, origin, fetchSite, fetchMode, csrf, contentTypeRequired, contentEncoding, idempotencyKey},
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{}, map[string]any{})}}},
			"responses":   responses(200, map[string]any{"$ref": "#/components/schemas/PreauthorizedEnrollmentRevokeResponse"}, 400, 401, 403, 404, 409, 503),
		},
		"head": map[string]any{"description": "HEAD is not supported", "responses": map[string]any{"405": errResponse("Method Not Allowed")}},
	}
}

func statusText(status int) string {
	// OpenAPI response keys are numeric strings. This small helper avoids
	// depending on HTTP status text for the key and keeps descriptions useful.
	switch status {
	case 200:
		return "200"
	case 201:
		return "201"
	case 400:
		return "400"
	case 401:
		return "401"
	case 403:
		return "403"
	case 404:
		return "404"
	case 409:
		return "409"
	case 405:
		return "405"
	case 503:
		return "503"
	default:
		return "default"
	}
}
