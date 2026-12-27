package httpapi

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func addMirrorMaterializationOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, _ := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	// #nosec G101 -- this is an OpenAPI authentication scheme description, not a credential.
	securitySchemes["MaterialiserBearer"] = map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "base64url-32-byte"}

	emptyRequest := map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}}
	digest := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}
	sha := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	url := map[string]any{"type": "string", "format": "uri", "pattern": "^https://"}
	refusalBody := map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"error", "reason"},
		"properties": map[string]any{"error": map[string]any{"type": "string", "enum": []string{"verified-mirror-artefact-unavailable"}}, "reason": map[string]any{"type": "string"}},
	}
	formulaName := map[string]any{"type": "string", "pattern": protocol.HomebrewMirrorArtefactAdmissionV1FormulaNamePattern}
	bottleTag := map[string]any{"type": "string", "pattern": protocol.HomebrewMirrorArtefactAdmissionV1BottleTagPattern}
	credentialResponse := map[string]any{
		"type": "object", "additionalProperties": false,
		"required": []string{"credentialId", "audience", "bearerToken", "expiresAt"},
		"properties": map[string]any{
			"credentialId": map[string]any{"type": "string", "format": "uuid"},
			"audience":     map[string]any{"type": "string", "const": "brewmdm.homebrew-mirror-materialiser/v1"},
			"bearerToken":  map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"},
			"expiresAt":    map[string]any{"type": "string", "format": "date-time"},
		},
	}
	jobRequest := map[string]any{
		"type": "object", "additionalProperties": false,
		"required": []string{"assignmentId", "assignmentRevision", "assignmentDigest", "materialisationPlanId", "materialisationPlanDigest", "formulaName", "bottleTag", "upstreamUrl", "artefactSha256", "mirrorUrl"},
		"properties": map[string]any{
			"assignmentId": map[string]any{"type": "string", "format": "uuid"}, "assignmentRevision": map[string]any{"type": "integer", "minimum": 1}, "assignmentDigest": digest,
			"materialisationPlanId": map[string]any{"type": "string", "format": "uuid"}, "materialisationPlanDigest": digest,
			"formulaName": formulaName, "bottleTag": bottleTag, "upstreamUrl": url,
			"artefactSha256": sha, "mirrorUrl": url,
		},
	}
	jobResponseProperties := map[string]any{
		"materialisationJobId": map[string]any{"type": "string", "format": "uuid"}, "materialisationJobDigest": digest,
		"assignmentId": map[string]any{"type": "string", "format": "uuid"}, "assignmentRevision": map[string]any{"type": "integer", "minimum": 1}, "assignmentDigest": digest,
		"materialisationPlanId": map[string]any{"type": "string", "format": "uuid"}, "materialisationPlanDigest": digest,
		"formulaName": formulaName, "bottleTag": bottleTag, "upstreamUrl": url,
		"artefactSha256": sha, "mirrorUrl": url, "validUntil": map[string]any{"type": "string", "format": "date-time"},
	}
	jobResponseRequired := []string{"materialisationJobId", "materialisationJobDigest", "assignmentId", "assignmentRevision", "assignmentDigest", "materialisationPlanId", "materialisationPlanDigest", "formulaName", "bottleTag", "upstreamUrl", "artefactSha256", "mirrorUrl", "validUntil"}
	jobResponse := map[string]any{"type": "object", "additionalProperties": false, "required": jobResponseRequired, "properties": jobResponseProperties}
	claimResponseProperties := make(map[string]any, len(jobResponseProperties)+3)
	for key, value := range jobResponseProperties {
		claimResponseProperties[key] = value
	}
	claimResponseProperties["claimLeaseId"] = map[string]any{"type": "string", "format": "uuid"}
	claimResponseProperties["claimLeaseGeneration"] = map[string]any{"type": "integer", "minimum": 1}
	claimResponseProperties["claimLeaseExpiresAt"] = map[string]any{"type": "string", "format": "date-time"}
	claimResponse := map[string]any{"type": "object", "additionalProperties": false, "required": append(append([]string{}, jobResponseRequired...), "claimLeaseId", "claimLeaseGeneration", "claimLeaseExpiresAt"), "properties": claimResponseProperties}
	receiptRequest := map[string]any{
		"type": "object", "additionalProperties": false,
		"required": []string{"materialisationRecordId", "receiptId", "materialisationJobId", "materialisationJobDigest", "claimLeaseId", "claimLeaseGeneration", "materialisationPlanId", "materialisationPlanDigest", "formulaName", "bottleTag", "artefactSha256", "mirrorUrl", "upstreamUrl", "upstreamArtefactSha256", "servedUrl", "servedArtefactSha256"},
		"properties": map[string]any{
			"materialisationRecordId":   map[string]any{"type": "string", "format": "uuid"},
			"receiptId":                 map[string]any{"type": "string", "format": "uuid"},
			"materialisationJobId":      map[string]any{"type": "string", "format": "uuid"},
			"materialisationJobDigest":  digest,
			"claimLeaseId":              map[string]any{"type": "string", "format": "uuid"},
			"claimLeaseGeneration":      map[string]any{"type": "integer", "minimum": 1},
			"materialisationPlanId":     map[string]any{"type": "string", "format": "uuid"},
			"materialisationPlanDigest": digest,
			"formulaName":               formulaName,
			"bottleTag":                 bottleTag,
			"artefactSha256":            sha,
			"mirrorUrl":                 url,
			"upstreamUrl":               url,
			"upstreamArtefactSha256":    sha,
			"servedUrl":                 url,
			"servedArtefactSha256":      sha,
		},
	}
	admissionRequest := map[string]any{
		"type": "object", "additionalProperties": false,
		"required": []string{"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "materialisationJobId", "materialisationJobDigest", "assignmentId", "assignmentRevision", "assignmentDigest", "materialisationPlanId", "materialisationPlanDigest", "formulaName", "bottleTag", "artefactSha256", "mirrorUrl"},
		"properties": map[string]any{
			"schemaId":                  map[string]any{"const": protocol.HomebrewMirrorArtefactAdmissionV1SchemaID},
			"protocolVersion":           map[string]any{"const": protocol.HomebrewMirrorArtefactAdmissionV1ProtocolVersion},
			"operationId":               map[string]any{"type": "string", "format": "uuid"},
			"deliveryAttemptId":         map[string]any{"type": "string", "format": "uuid"},
			"offerDigest":               digest,
			"materialisationJobId":      map[string]any{"type": "string", "format": "uuid"},
			"materialisationJobDigest":  digest,
			"assignmentId":              map[string]any{"type": "string", "format": "uuid"},
			"assignmentRevision":        map[string]any{"type": "integer", "minimum": 1},
			"assignmentDigest":          digest,
			"materialisationPlanId":     map[string]any{"type": "string", "format": "uuid"},
			"materialisationPlanDigest": digest,
			"formulaName":               formulaName,
			"bottleTag":                 bottleTag,
			"artefactSha256":            sha,
			"mirrorUrl":                 url,
		},
	}
	browserSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	browserParameters := []any{
		map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
		map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"},
	}
	paths["/api/v1/homebrew-mirror-materialiser-credentials"] = map[string]any{"post": map[string]any{
		"summary": "Issue a dedicated customer-operated materialiser credential", "security": browserSecurity,
		"description": "Issue a mirror materialiser credential for up to 24 hours. When an agent credential issues it, it expires no later than that credential and stops working as soon as the issuing credential is revoked.",
		"parameters":  browserParameters, "requestBody": jsonBodySchema(emptyRequest), "responses": map[string]any{
			"201": map[string]any{"description": "Materialiser credential issued", "content": map[string]any{"application/json": map[string]any{"schema": credentialResponse}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Owner or Admin authority with a fresh passkey proof required (minting reveals a bearer token)"}, "503": map[string]any{"description": "Service unavailable"},
		},
	}}
	paths["/api/v1/homebrew-mirror-materialiser-credentials/{credentialId}/revoke"] = map[string]any{"post": map[string]any{
		"summary": "Revoke a customer-operated materialiser credential", "security": browserSecurity,
		"parameters":  append([]any{map[string]any{"name": "credentialId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}, browserParameters...),
		"requestBody": jsonBodySchema(emptyRequest), "responses": map[string]any{
			"204": map[string]any{"description": "Materialiser credential revoked"}, "400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Owner or Admin authority required"}, "409": map[string]any{"description": "Credential is absent, already revoked, or belongs to another owner"}, "503": map[string]any{"description": "Service unavailable"},
		},
	}}
	paths["/api/v1/homebrew-mirror-materialisation-jobs"] = map[string]any{"post": map[string]any{
		"summary": "Create an immutable server-authored mirror materialisation job", "security": browserSecurity,
		"parameters": browserParameters, "requestBody": jsonBodySchema(jobRequest), "responses": map[string]any{
			"201": map[string]any{"description": "Materialisation job created", "content": map[string]any{"application/json": map[string]any{"schema": jobResponse}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Owner or Admin authority required"},
			"409": map[string]any{"description": "Assignment coordinates are no longer current or the job already exists"}, "503": map[string]any{"description": "Service unavailable"},
		},
	}}
	paths["/api/v1/homebrew-mirror-materialisation-jobs/claim"] = map[string]any{"post": map[string]any{
		"summary": "Claim one immutable mirror materialisation job with generation fencing", "security": []map[string]any{{"MaterialiserBearer": []string{}}},
		"requestBody": jsonBodySchema(emptyRequest), "responses": map[string]any{"200": map[string]any{"description": "Materialisation job claimed", "content": map[string]any{"application/json": map[string]any{"schema": claimResponse}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "No claimable job"}, "503": map[string]any{"description": "Service unavailable"}},
	}}
	paths["/api/v1/homebrew-mirror-materialisations"] = map[string]any{"post": map[string]any{
		"summary": "Record a customer-operated mirror materialisation", "security": []map[string]any{{"MaterialiserBearer": []string{}}},
		"requestBody": jsonBodySchema(receiptRequest), "responses": map[string]any{"201": map[string]any{"description": "Materialisation recorded"}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Receipt does not match the current claimed materialisation job"}, "503": map[string]any{"description": "Service unavailable"}},
	}}
	pinsRequest := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"mirrorBaseUrl"},
		"properties": map[string]any{"mirrorBaseUrl": url}}
	pinsResponse := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"instanceId", "observedAt", "objects"},
		"properties": map[string]any{
			"instanceId": map[string]any{"type": "string", "format": "uuid"},
			"observedAt": map[string]any{"type": "string", "format": "date-time"},
			"objects": map[string]any{"type": "object", "maxProperties": adminapi.MirrorRetentionLimitsV1().MaximumObjects,
				"propertyNames": map[string]any{"pattern": "^sha256:[0-9a-f]{64}$"},
				"additionalProperties": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{
					mirrormaterialization.PinAssignedSnapshot, mirrormaterialization.PinInFlightOperation, mirrormaterialization.PinMaterialisationJob,
					mirrormaterialization.PinRollbackWindow,
				}}}},
		}}
	paths[mirrormaterialization.MirrorPinsPath] = map[string]any{"post": map[string]any{
		"summary": "Read the current pins for a customer's online mirror objects", "security": []map[string]any{{"MaterialiserBearer": []string{}}},
		"requestBody": jsonBodySchema(pinsRequest), "responses": map[string]any{
			"200": map[string]any{"description": "Known flat online objects and their current reasons", "content": map[string]any{"application/json": map[string]any{"schema": pinsResponse}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Pin snapshot unavailable"},
		},
	}}
	offerRequest := map[string]any{
		"type": "object", "additionalProperties": false,
		"required": []string{"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "bottleTag"},
		"properties": map[string]any{
			"schemaId":          map[string]any{"const": protocol.HomebrewMirrorArtefactOfferRequestV1SchemaID},
			"protocolVersion":   map[string]any{"const": protocol.HomebrewMirrorArtefactAdmissionV1ProtocolVersion},
			"operationId":       map[string]any{"type": "string", "format": "uuid"},
			"deliveryAttemptId": map[string]any{"type": "string", "format": "uuid"},
			"offerDigest":       digest,
			"bottleTag":         map[string]any{"type": "string", "pattern": protocol.HomebrewMirrorArtefactAdmissionV1BottleTagPattern},
		},
	}
	paths["/agent/v1/homebrew-mirror-artefact-offers"] = map[string]any{"post": map[string]any{
		"summary": "Resolve the admission tuple of the verified mirror object for a remote formula operation", "security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": jsonBodySchema(offerRequest), "responses": map[string]any{"200": map[string]any{"description": "Admission tuple to post unchanged to the admission route", "content": map[string]any{"application/json": map[string]any{"schema": admissionRequest}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "No verified mirror artefact is admissible", "content": map[string]any{"application/json": map[string]any{"schema": refusalBody}}}, "503": map[string]any{"description": "Service unavailable"}},
	}}
	paths["/agent/v1/homebrew-mirror-artefact-admissions"] = map[string]any{"post": map[string]any{
		"summary": "Admit an artefact operation only when its verified mirror artefact is available", "security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": jsonBodySchema(admissionRequest), "responses": map[string]any{"204": map[string]any{"description": "Artefact operation admitted"}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Verified mirror artefact unavailable"}, "503": map[string]any{"description": "Service unavailable"}},
	}}
	grantProperties := make(map[string]any)
	for key, value := range admissionRequest["properties"].(map[string]any) {
		grantProperties[key] = value
	}
	grantProperties["schemaId"] = map[string]any{"const": protocol.HomebrewMirrorArtefactAdmissionGrantV1SchemaID}
	grantProperties["protocolVersion"] = map[string]any{"const": protocol.HomebrewMirrorArtefactAdmissionGrantV1ProtocolVersion}
	for _, key := range []string{"grantId", "instanceId", "deviceId"} {
		grantProperties[key] = map[string]any{"type": "string", "format": "uuid"}
	}
	for _, key := range []string{"assignmentRevision", "signingKeyEpoch"} {
		grantProperties[key] = map[string]any{"type": "integer", "minimum": 1, "maximum": protocol.HomebrewMirrorArtefactAdmissionGrantV1MaximumSafeInteger}
	}
	grantProperties["operation"] = map[string]any{"type": "string", "enum": []string{protocol.HomebrewMirrorArtefactAdmissionGrantV1OperationInstall, protocol.HomebrewMirrorArtefactAdmissionGrantV1OperationUpgrade}}
	grantProperties["issuedAt"] = map[string]any{"type": "integer", "minimum": 0, "maximum": protocol.HomebrewMirrorArtefactAdmissionGrantV1MaximumTimestampSeconds}
	grantProperties["expiresAt"] = map[string]any{"type": "integer", "minimum": 1, "maximum": protocol.HomebrewMirrorArtefactAdmissionGrantV1MaximumTimestampSeconds}
	grantProperties["signature"] = map[string]any{"type": "string", "pattern": protocol.HomebrewMirrorArtefactAdmissionGrantV1P1363SignaturePattern}
	grantRequired := append(append([]string{}, admissionRequest["required"].([]string)...), "grantId", "instanceId", "deviceId", "operation", "signingKeyEpoch", "issuedAt", "expiresAt", "signature")
	grant := map[string]any{"type": "object", "additionalProperties": false, "required": grantRequired, "properties": grantProperties}
	paths["/agent/v1/homebrew-mirror-artefact-admission-grants"] = map[string]any{"post": map[string]any{
		"summary": "Issue a short-lived signed grant for an admitted mirror artefact operation", "security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": jsonBodySchema(admissionRequest), "responses": map[string]any{"200": map[string]any{"description": "Signed mirror artefact admission grant", "content": map[string]any{"application/json": map[string]any{"schema": grant}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Verified mirror artefact unavailable"}, "503": map[string]any{"description": "Service or signing root unavailable"}},
	}}
}

func jsonBodySchema(schema map[string]any) map[string]any {
	return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
}
