package httpapi

import endpointupdateprotocol "github.com/m7kni/brewmdm-protocol/go/endpointupdate"

func addEndpointUpdatePackageOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	securitySchemes, _ := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}

	manifestID := map[string]any{"name": "manifestId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	binaryPackage := map[string]any{"type": "string", "format": "binary"}
	ownerStore := map[string]any{
		"description": "Store immutable package bytes for a verified endpoint update manifest",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  []map[string]any{manifestID},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/octet-stream": map[string]any{"schema": binaryPackage}}},
		"responses": map[string]any{
			"204": map[string]any{"description": "Stored", "headers": noStoreOpenAPIHeader()},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Not found"},
			"409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Unavailable"},
		},
	}
	addOpenAPIErrorSchemas(ownerStore, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})

	agentOpen := map[string]any{
		"description": "Download the authenticated device's exact authorized immutable endpoint update package",
		"security":    []map[string]any{{"DeviceSessionBearer": []string{}}},
		"parameters":  []map[string]any{manifestID},
		"responses": map[string]any{
			"200": map[string]any{
				"description": "Success",
				"headers": map[string]any{
					"Cache-Control":  map[string]any{"schema": map[string]any{"const": "no-store"}},
					"Content-Type":   map[string]any{"schema": map[string]any{"const": "application/octet-stream"}},
					"Content-Length": map[string]any{"schema": map[string]any{"type": "integer", "format": "int64", "minimum": endpointupdateprotocol.EndpointUpdateV1MinimumPackageSizeBytes, "maximum": endpointupdateprotocol.EndpointUpdateV1MaximumPackageSizeBytes}},
				},
				"content": map[string]any{"application/octet-stream": map[string]any{"schema": binaryPackage}},
			},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"},
			"409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Unavailable"},
		},
	}
	addOpenAPIErrorSchemas(agentOpen, map[string]string{"400": "invalid-request", "401": "unauthorized", "409": "endpoint-update-conflict", "503": "unavailable"})

	paths["/api/v1/endpoint-update/packages/{manifestId}"] = map[string]any{"put": ownerStore}
	document["paths"].(map[string]any)["/agent/v1/endpoint-update/packages/{manifestId}"] = map[string]any{"get": agentOpen}
	addBrowserSessionPaths(document, paths)
}

func addAgentEndpointUpdateOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	addEndpointUpdateManifestOpenAPISchema(document)
	addEndpointUpdateRollbackDirectiveOpenAPISchema(document)

	schemas["AgentEndpointUpdateAssignmentV1"] = closedOpenAPIObject([]string{"manifest"}, map[string]any{"manifest": ref("EndpointUpdateManifestV1")})
	schemas["AgentEndpointUpdateRollbackAssignmentV1"] = closedOpenAPIObject([]string{"directive", "destinationManifest"}, map[string]any{
		"directive": ref("RollbackDirectiveV1"), "destinationManifest": ref("EndpointUpdateManifestV1"),
	})
	schemas["AgentEndpointUpdateResolutionV1"] = closedOpenAPIObject([]string{"assignment", "rollbackAssignment", "pollAfterSeconds"}, map[string]any{
		"assignment":         map[string]any{"oneOf": []any{ref("AgentEndpointUpdateAssignmentV1"), map[string]any{"type": "null"}}},
		"rollbackAssignment": map[string]any{"oneOf": []any{ref("AgentEndpointUpdateRollbackAssignmentV1"), map[string]any{"type": "null"}}},
		"pollAfterSeconds":   map[string]any{"const": endpointupdateprotocol.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds},
	})
	schemas["AgentEndpointUpdateStageV1"] = closedOpenAPIObject([]string{"manifestId"}, map[string]any{
		"manifestId": map[string]any{"type": "string", "format": "uuid"},
	})
	schemas["AgentEndpointUpdateOutcomeV1"] = closedOpenAPIObject([]string{"manifestId", "outcome"}, map[string]any{
		"manifestId": map[string]any{"type": "string", "format": "uuid"},
		"outcome":    map[string]any{"type": "string", "enum": []string{"applied", "failed"}},
	})
	paths["/agent/v1/endpoint-update/resolve"] = map[string]any{"get": map[string]any{
		"description": "Resolve the signed endpoint update manifest assigned to the authenticated device",
		"security":    []map[string]any{{"DeviceSessionBearer": []string{}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Success", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": ref("AgentEndpointUpdateResolutionV1")}}},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Unauthorized"},
			"409": map[string]any{"description": "Conflict"},
			"503": map[string]any{"description": "Unavailable"},
		},
	}}
	paths["/agent/v1/endpoint-update/outcomes"] = map[string]any{"post": map[string]any{
		"description": "Record the authenticated device's terminal outcome for its current assigned update",
		"security":    []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("AgentEndpointUpdateOutcomeV1")}}},
		"responses":   map[string]any{"204": map[string]any{"description": "Recorded", "headers": noStoreOpenAPIHeader()}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	paths["/agent/v1/endpoint-update/stages"] = map[string]any{"post": map[string]any{
		"description": "Record durable staging for the authenticated device's current assigned update",
		"security":    []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("AgentEndpointUpdateStageV1")}}},
		"responses":   map[string]any{"204": map[string]any{"description": "Recorded", "headers": noStoreOpenAPIHeader()}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}

func addEndpointUpdateManifestOpenAPISchema(document map[string]any) {
	_, schemas := openAPIComponents(document)

	uuid := map[string]any{"type": "string", "format": "uuid"}
	positiveInteger := map[string]any{"type": "integer", "minimum": 1}
	compatibility := closedOpenAPIObject([]string{"minimumAgentVersion", "maximumAgentVersion", "minimumMacOSVersion", "maximumMacOSVersion"}, map[string]any{
		"minimumAgentVersion": map[string]any{"type": "string"},
		"maximumAgentVersion": map[string]any{"type": "string"},
		"minimumMacOSVersion": map[string]any{"type": "string"},
		"maximumMacOSVersion": map[string]any{"type": "string"},
	})
	schemas["EndpointUpdateManifestV1"] = closedOpenAPIObject([]string{
		"schemaId", "protocolVersion", "manifestId", "projectTrustRootId", "packageIdentifier",
		"developerTeamIdentifier", "releaseVersion", "packageSizeBytes", "packageSha256", "compatibility",
		"channel", "rolloutRing", "rollbackFloor", "issuedAt", "expiresAt", "signature",
	}, map[string]any{
		"schemaId":                map[string]any{"const": "urn:brewmdm:protocol:endpoint-update-manifest:v1"},
		"protocolVersion":         map[string]any{"const": endpointupdateprotocol.EndpointUpdateV1ProtocolVersion},
		"manifestId":              uuid,
		"projectTrustRootId":      map[string]any{"type": "string"},
		"packageIdentifier":       map[string]any{"type": "string"},
		"developerTeamIdentifier": map[string]any{"type": "string"},
		"releaseVersion":          map[string]any{"type": "string"},
		"packageSizeBytes":        positiveInteger,
		"packageSha256":           map[string]any{"type": "string"},
		"compatibility":           compatibility,
		"channel":                 map[string]any{"type": "string", "enum": []string{"stable", "beta"}},
		"rolloutRing":             map[string]any{"type": "string", "enum": []string{"canary", "early", "broad"}},
		"rollbackFloor":           map[string]any{"type": "integer", "minimum": 0},
		"issuedAt":                positiveInteger,
		"expiresAt":               positiveInteger,
		"signature":               map[string]any{"type": "string"},
	})
}

func addEndpointUpdateRollbackDirectiveOpenAPISchema(document map[string]any) {
	_, schemas := openAPIComponents(document)
	schemas["RollbackDirectiveV1"] = closedOpenAPIObject([]string{"schemaId", "protocolVersion", "directiveId", "rollbackTrustRootId", "fromManifestDigest", "toManifestDigest", "rollbackFloor", "issuedAt", "expiresAt", "signature"}, map[string]any{
		"schemaId": map[string]any{"const": "urn:brewmdm:protocol:rollback-directive:v1"}, "protocolVersion": map[string]any{"const": endpointupdateprotocol.EndpointUpdateV1ProtocolVersion},
		"directiveId": map[string]any{"type": "string", "format": "uuid"}, "rollbackTrustRootId": map[string]any{"type": "string"},
		"fromManifestDigest": map[string]any{"type": "string"}, "toManifestDigest": map[string]any{"type": "string"}, "rollbackFloor": map[string]any{"type": "integer", "minimum": 0},
		"issuedAt": map[string]any{"type": "integer", "minimum": 1}, "expiresAt": map[string]any{"type": "integer", "minimum": 1}, "signature": map[string]any{"type": "string"},
	})
}

func addOwnerEndpointUpdateOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	addEndpointUpdateManifestOpenAPISchema(document)
	addEndpointUpdateRollbackDirectiveOpenAPISchema(document)
	ring := map[string]any{"type": "string", "enum": []string{"canary", "early", "broad"}}
	state := map[string]any{"type": "string", "enum": []string{"pending", "active", "halted", "complete"}}
	variant := endpointUpdateVariantOpenAPI()
	schemas["OwnerEndpointUpdateRingAssignmentV1"] = closedOpenAPIObject([]string{"ring"}, map[string]any{"ring": ring})
	schemas["OwnerEndpointUpdateRingManifestsV1"] = closedOpenAPIObject([]string{"canary", "early", "broad"}, map[string]any{
		"canary": ref("EndpointUpdateManifestV1"), "early": ref("EndpointUpdateManifestV1"), "broad": ref("EndpointUpdateManifestV1"),
	})
	schemas["OwnerEndpointUpdateReleaseCreateV1"] = closedOpenAPIObject([]string{"endpointUpdateVariant", "manifests"}, map[string]any{"endpointUpdateVariant": variant, "manifests": ref("OwnerEndpointUpdateRingManifestsV1")})
	schemas["OwnerEndpointUpdateRingStatesV1"] = closedOpenAPIObject([]string{"canary", "early", "broad"}, map[string]any{"canary": state, "early": state, "broad": state})
	schemas["OwnerEndpointUpdateReleaseV1"] = closedOpenAPIObject([]string{"id", "version", "endpointUpdateVariant", "rings"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "version": map[string]any{"type": "string"}, "endpointUpdateVariant": variant, "rings": ref("OwnerEndpointUpdateRingStatesV1"),
	})
	schemas["OwnerEndpointUpdateReleaseEnvelopeV1"] = closedOpenAPIObject([]string{"release"}, map[string]any{"release": ref("OwnerEndpointUpdateReleaseV1")})
	counts := closedOpenAPIObject([]string{"assigned", "staged", "applied", "failed"}, map[string]any{
		"assigned": positiveIntegerOrZero(), "staged": positiveIntegerOrZero(), "applied": positiveIntegerOrZero(), "failed": positiveIntegerOrZero(),
	})
	failureRatio := closedOpenAPIObject([]string{"basisPoints", "limitBasisPoints", "denominator"}, map[string]any{
		"basisPoints": positiveIntegerOrZero(), "limitBasisPoints": positiveIntegerOrZero(), "denominator": positiveIntegerOrZero(),
	})
	ringSummary := closedOpenAPIObject([]string{"state", "counts", "failureRatio"}, map[string]any{
		"state": state, "counts": counts, "failureRatio": failureRatio,
	})
	ringBreakdown := closedOpenAPIObject([]string{"canary", "early", "broad"}, map[string]any{"canary": ringSummary, "early": ringSummary, "broad": ringSummary})
	releaseState := map[string]any{"type": "string", "enum": []string{"active", "halted", "complete"}}
	releaseSummary := closedOpenAPIObject([]string{"id", "version", "endpointUpdateVariant", "state", "createdAt", "rings"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "version": map[string]any{"type": "string"}, "endpointUpdateVariant": variant, "state": releaseState,
		"createdAt": map[string]any{"type": "string", "format": "date-time"}, "rings": ringBreakdown,
	})
	schemas["OwnerEndpointUpdateReleaseSummaryV1"] = releaseSummary
	schemas["OwnerEndpointUpdateReleasePageV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("OwnerEndpointUpdateReleaseSummaryV1")}, "nextCursor": map[string]any{"type": []string{"string", "null"}},
	})
	transition := closedOpenAPIObject([]string{"ring", "fromState", "toState", "reason", "actorUserId", "occurredAt"}, map[string]any{
		"ring": ring, "fromState": state, "toState": state,
		"reason":      map[string]any{"type": "string", "enum": []string{"manual-promotion", "manual-halt", "automatic-failure-threshold"}},
		"actorUserId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}, "occurredAt": map[string]any{"type": "string", "format": "date-time"},
	})
	schemas["OwnerEndpointUpdateReleaseDetailV1"] = closedOpenAPIObject([]string{"id", "version", "endpointUpdateVariant", "state", "createdAt", "rings", "transitionHistory"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "version": map[string]any{"type": "string"}, "endpointUpdateVariant": variant, "state": releaseState,
		"createdAt": map[string]any{"type": "string", "format": "date-time"}, "rings": ringBreakdown,
		"transitionHistory": map[string]any{"type": "array", "items": transition},
	})
	schemas["OwnerEndpointUpdateReleaseDetailEnvelopeV1"] = closedOpenAPIObject([]string{"release"}, map[string]any{"release": ref("OwnerEndpointUpdateReleaseDetailV1")})
	empty := closedOpenAPIObject([]string{}, map[string]any{})
	assignRing := waveSixBrowserOperation("Assign a device to a closed endpoint update ring", ref("OwnerEndpointUpdateRingAssignmentV1"), nil, "204")
	assignRing["parameters"] = []map[string]any{{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}
	assignRing["responses"].(map[string]any)["404"] = map[string]any{"description": "Not found"}
	addOpenAPIErrorSchemas(assignRing, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
	paths["/api/v1/devices/{deviceId}/update-ring"] = map[string]any{"put": assignRing}
	releaseList := waveSixBrowserOperation("List endpoint update releases", nil, ref("OwnerEndpointUpdateReleasePageV1"), "200")
	releaseList["parameters"] = []map[string]any{
		{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		{"name": "state", "in": "query", "required": false, "schema": releaseState},
		{"name": "sort", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"createdAt", "version"}}},
		{"name": "direction", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"asc", "desc"}}},
		{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
	}
	addOpenAPIErrorSchemas(releaseList, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
	paths["/api/v1/endpoint-update/releases"] = map[string]any{
		"get":  releaseList,
		"post": waveSixBrowserOperation("Ingest one verified signed manifest per rollout ring", ref("OwnerEndpointUpdateReleaseCreateV1"), ref("OwnerEndpointUpdateReleaseEnvelopeV1"), "201"),
	}
	releaseDetail := waveSixBrowserOperation("Read one endpoint update release", nil, ref("OwnerEndpointUpdateReleaseDetailEnvelopeV1"), "200")
	releaseDetail["parameters"] = []map[string]any{{"name": "releaseId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}
	releaseDetail["responses"].(map[string]any)["404"] = map[string]any{"description": "Not found"}
	addOpenAPIErrorSchemas(releaseDetail, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
	paths["/api/v1/endpoint-update/releases/{releaseId}"] = map[string]any{"get": releaseDetail}
	paths["/api/v1/endpoint-update/rollback-directives"] = map[string]any{"post": waveSixBrowserOperation("Persist an offline-signed rollback directive for verified serving", ref("RollbackDirectiveV1"), nil, "204")}
	paths["/api/v1/endpoint-update/releases/{releaseId}/promote"] = withUUIDPath(map[string]any{"post": waveSixBrowserOperation("Promote the active rollout ring", empty, ref("OwnerEndpointUpdateReleaseEnvelopeV1"), "200")}, "releaseId")
	paths["/api/v1/endpoint-update/releases/{releaseId}/halt"] = withUUIDPath(map[string]any{"post": waveSixBrowserOperation("Halt the rollout in every incomplete ring", empty, ref("OwnerEndpointUpdateReleaseEnvelopeV1"), "200")}, "releaseId")
	addBrowserSessionPaths(document, paths)
}

func positiveIntegerOrZero() map[string]any { return map[string]any{"type": "integer", "minimum": 0} }
