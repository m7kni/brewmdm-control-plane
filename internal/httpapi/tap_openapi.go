package httpapi

func addTapOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	nonNegativeInteger := map[string]any{"type": "integer", "minimum": 0}
	tap := closedOpenAPIObject([]string{"name", "devices", "packages"}, map[string]any{
		"name":     map[string]any{"type": "string"},
		"devices":  nonNegativeInteger,
		"packages": nonNegativeInteger,
	})
	page := closedOpenAPIObject([]string{"items", "truncated"}, map[string]any{"items": map[string]any{"type": "array", "items": tap}, "truncated": map[string]any{"type": "boolean"}})
	schemas["TapV1"] = tap
	schemas["TapPageV1"] = page
	browserSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	browserParameters := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	paths["/api/v1/taps"] = map[string]any{"get": map[string]any{
		"summary":  "List taps observed in the current fleet inventory",
		"security": browserSecurity, "parameters": browserParameters,
		"responses": map[string]any{"200": map[string]any{"description": "Observed taps", "content": map[string]any{"application/json": map[string]any{"schema": page}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service Unavailable"}},
	}}
	tapRequest := closedOpenAPIObject([]string{"name", "gitRemoteURL"}, map[string]any{
		"name": map[string]any{"type": "string", "minLength": 3}, "gitRemoteURL": map[string]any{"type": "string", "format": "uri"},
	})
	groupTarget := closedOpenAPIObject([]string{"groupId", "revision"}, map[string]any{
		"groupId": map[string]any{"type": "string", "format": "uuid"}, "revision": map[string]any{"type": "integer", "minimum": 1},
	})
	createRequest := closedOpenAPIObject([]string{"schemaVersion", "tap"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "tap": tapRequest,
		"targetEndpointIds": map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "items": map[string]any{"type": "string", "format": "uuid"}},
		"targetGroup":       groupTarget,
	})
	createRequest["oneOf"] = []map[string]any{
		{"required": []string{"targetEndpointIds"}, "not": map[string]any{"required": []string{"targetGroup"}}},
		{"required": []string{"targetGroup"}, "not": map[string]any{"required": []string{"targetEndpointIds"}}},
	}
	authoredTap := closedOpenAPIObject([]string{"name", "gitRemoteURL", "connectionTrust", "credentialHandoff"}, map[string]any{
		"name": map[string]any{"type": "string"}, "gitRemoteURL": map[string]any{"type": "string", "format": "uri"},
		"connectionTrust": map[string]any{"const": "https-system-pki-same-origin/v1"}, "credentialHandoff": map[string]any{"const": "none"},
	})
	targetBinding := closedOpenAPIObject([]string{"endpointId", "deviceKeyId", "deviceKeyFingerprint", "authorityVersion"}, map[string]any{
		"endpointId": map[string]any{"type": "string", "format": "uuid"}, "deviceKeyId": map[string]any{"type": "string", "format": "uuid"},
		"deviceKeyFingerprint": map[string]any{"type": "string"}, "authorityVersion": map[string]any{"type": "integer", "minimum": 1},
	})
	policyIdentity := closedOpenAPIObject([]string{"effectiveRevision", "authenticatedEnvelopeDigest"}, map[string]any{
		"effectiveRevision": map[string]any{"type": "integer", "minimum": 1}, "authenticatedEnvelopeDigest": map[string]any{"type": "string"},
	})
	target := closedOpenAPIObject([]string{"targetBinding", "policyIdentity"}, map[string]any{"targetBinding": targetBinding, "policyIdentity": policyIdentity})
	groupProvenance := closedOpenAPIObject([]string{"groupId", "revision", "name", "membershipDigest"}, map[string]any{
		"groupId": map[string]any{"type": "string", "format": "uuid"}, "revision": map[string]any{"type": "integer", "minimum": 1},
		"name": map[string]any{"type": "string", "minLength": 1}, "membershipDigest": map[string]any{"type": "string"}, "skippedTargets": skippedTargetsSchema(),
	})
	createResponse := closedOpenAPIObject([]string{"schemaVersion", "operationId", "tap", "targets", "targetGroup", "createdAt", "replayed"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "operationId": map[string]any{"type": "string", "format": "uuid"}, "tap": authoredTap,
		"targets":     map[string]any{"type": "array", "minItems": 1, "items": target},
		"targetGroup": map[string]any{"oneOf": []map[string]any{groupProvenance, {"type": "null"}}},
		"createdAt":   map[string]any{"type": "string", "format": "date-time"}, "replayed": map[string]any{"type": "boolean"},
		"leftOut": leftOutOpenAPI(),
	})
	schemas["TapOperationCreateV1"] = createRequest
	schemas["TapOperationV1"] = createResponse
	paths["/api/v1/tap-operations"] = map[string]any{"post": map[string]any{
		"summary":     "Author one immutable public tap operation",
		"description": "Tap operations are switched off: a valid request is refused with 409 and nothing is queued. Adding or changing a tap requires fleet-wide software.manage alone (without operations.create); using an already-configured tap requires operations.create.",
		"security":    browserSecurity,
		"parameters": []map[string]any{
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 16, "maxLength": 128}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": createRequest}}},
		"responses": map[string]any{
			"201": map[string]any{"description": "Tap operation authored", "content": map[string]any{"application/json": map[string]any{"schema": createResponse}}},
			"400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"},
			"404": map[string]any{"description": "Not Found"}, "409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Service Unavailable"},
		},
	}}
	addBrowserSessionPaths(document, paths)
}

// installTapAuthorityDescription covers each route that can start an install.
const installTapAuthorityDescription = "An install of a package named in full, as owner/tap/package, adds that tap to a device that does not have it. Unless the tap is already set up, this also requires fleet-wide software.manage alongside operations.create. A tap is set up when the newest tap operation for its name used the default remote, or when the policy of every target device trusts it with that remote."
