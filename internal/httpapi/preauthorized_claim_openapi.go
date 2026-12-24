package httpapi

import (
	"maps"
	"net/http"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// addPreauthorizedClaimOpenAPI is conditional on a mounted pre-authorised
// claim service and describes the same closed objects as the strict decoder.
func addPreauthorizedClaimOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	uuid := map[string]any{"type": "string", "format": "uuid"}
	b64 := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}
	publicKey := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{87}$"}
	variant := map[string]any{"type": "string", "enum": []string{"test", "production"}}
	name := map[string]any{"type": "string", "minLength": 1}
	claimInitiation := closedOpenAPIObject(
		[]string{"messageType", "protocolVersion", "endpointUpdateVariant", "proposedDeviceName", "publicKey", "preAuthorization"},
		map[string]any{
			"messageType":           map[string]any{"const": "preauthorized-claim-initiation"},
			"protocolVersion":       map[string]any{"const": 2},
			"endpointUpdateVariant": variant,
			"proposedDeviceName":    name,
			"publicKey":             publicKey,
			"preAuthorization":      b64,
			"serialNumber": map[string]any{
				"type": "string", "minLength": 1, "maxLength": deviceauthv2.DeviceAuthenticationV2EnrollmentPresenterSerialNumberUTF8Bytes,
				"description": "The Mac's serial number as the agent reports it, counted in UTF-8 bytes. Sent with hardwareUuid or not at all. A token that automatic agent rollout sent to one Mac needs both.",
			},
			"hardwareUuid": map[string]any{
				"type": "string", "format": "uuid",
				"description": "The Mac's hardware UUID in lower case. Sent with serialNumber or not at all.",
			},
		},
	)
	claimInitiation["dependentRequired"] = map[string]any{"serialNumber": []string{"hardwareUuid"}, "hardwareUuid": []string{"serialNumber"}}
	// Version 3 adds the platform and key custody.
	claimInitiationV3 := openAPIObjectWith(claimInitiation, map[string]any{
		"protocolVersion": map[string]any{"const": 3},
		"platform":        openAPIEnrollmentPlatform(), "deviceIdentityCustody": openAPIEnrollmentCustody(),
	})
	claimRefused := closedOpenAPIObject(
		[]string{"messageType", "protocolVersion", "reason"},
		map[string]any{
			"messageType":     map[string]any{"const": "preauthorized-claim-refused"},
			"protocolVersion": map[string]any{"const": 2},
			"reason":          map[string]any{"const": "authorization-refused"},
		},
	)
	interactiveClaimCreated := closedOpenAPIObject(
		[]string{"messageType", "protocolVersion", "instanceId", "claimId", "claimSecret", "locatorCode", "verificationUri", "expiresAt", "proofKind", "challenge", "challengeId", "deviceId", "keyId", "method", "registeredRoute", "issuedAt", "challengeExpiresAt", "bodyDigest"},
		map[string]any{
			"messageType":        map[string]any{"const": "interactive-claim-created"},
			"protocolVersion":    map[string]any{"const": 2},
			"instanceId":         map[string]any{"type": "string", "format": "uuid"},
			"claimId":            map[string]any{"type": "string", "format": "uuid"},
			"claimSecret":        b64,
			"locatorCode":        map[string]any{"type": "string", "minLength": 8, "maxLength": 8},
			"verificationUri":    map[string]any{"type": "string", "format": "uri"},
			"expiresAt":          map[string]any{"type": "integer", "minimum": 0},
			"proofKind":          map[string]any{"const": "enrollment-key-possession"},
			"challenge":          b64,
			"challengeId":        map[string]any{"type": "string", "format": "uuid"},
			"deviceId":           map[string]any{"type": "string", "format": "uuid"},
			"keyId":              map[string]any{"type": "string", "format": "uuid"},
			"method":             map[string]any{"const": "POST"},
			"registeredRoute":    map[string]any{"const": "/agent/v1/enrollment/complete"},
			"issuedAt":           map[string]any{"type": "integer", "minimum": 0},
			"challengeExpiresAt": map[string]any{"type": "integer", "minimum": 0},
			"bodyDigest":         b64,
		},
	)
	schemas["PreauthorizedClaimInitiationV2"] = claimInitiation
	schemas["PreauthorizedClaimInitiationV3"] = claimInitiationV3
	schemas["PreauthorizedClaimCreatedV2"] = preauthorizedClaimCreatedOpenAPI(uuid, b64)
	schemas["PreauthorizedClaimRefusedV2"] = claimRefused
	schemas["InteractiveClaimCreatedV2"] = interactiveClaimCreated

	claimOperation := paths["/agent/v1/enrollment/claims"].(map[string]any)["post"].(map[string]any)
	claimOperation["description"] = "Create an interactive or pre-authorised enrollment claim"
	claimOperation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
		{"$ref": "#/components/schemas/DeviceEnrollmentClaimInitiationV2"},
		{"$ref": "#/components/schemas/PreauthorizedClaimInitiationV2"},
		{"$ref": "#/components/schemas/PreauthorizedClaimInitiationV3"},
	}}}}}
	responses := claimOperation["responses"].(map[string]any)
	responses["200"] = map[string]any{"description": http.StatusText(http.StatusOK), "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/PreauthorizedClaimCreatedV2"}}}}
	responses["201"] = map[string]any{"description": http.StatusText(http.StatusCreated), "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
		{"$ref": "#/components/schemas/InteractiveClaimCreatedV2"},
		{"$ref": "#/components/schemas/PreauthorizedClaimCreatedV2"},
	}}}}}
	responses["403"] = map[string]any{"description": http.StatusText(http.StatusForbidden), "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/PreauthorizedClaimRefusedV2"}}}}
	addEnrollmentCommitmentV2OpenAPI(paths, schemas)
}

// addEnrollmentCommitmentV2OpenAPI describes the later steps of a version 3
// claim. Each is its version 1 message with the custody the device signs.
func addEnrollmentCommitmentV2OpenAPI(paths, schemas map[string]any) {
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	content := func(value any) map[string]any {
		return value.(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	}
	extend := func(from, to string, members map[string]any) {
		members["platform"], members["deviceIdentityCustody"] = openAPIEnrollmentPlatform(), openAPIEnrollmentCustody()
		members["homebrewPrefix"] = map[string]any{"type": "string", "enum": []string{"/opt/homebrew", "/home/linuxbrew/.linuxbrew"}, "description": "/opt/homebrew for macos, /home/linuxbrew/.linuxbrew for linux."}
		schemas[to] = openAPIObjectWith(schemas[from].(map[string]any), members)
	}
	seconds := func() map[string]any { return map[string]any{"type": "integer", "minimum": 0} }
	version := func() map[string]any { return map[string]any{"const": 2} }
	extend("EnrollmentPlatformPrefixProposalV1", "EnrollmentPlatformPrefixProposalV2", map[string]any{})
	extend("EnrollmentCommitmentChallengeV1", "EnrollmentCommitmentChallengeV2", map[string]any{"protocolVersion": version()})
	extend("EnrollmentCommitmentSubmissionV1", "EnrollmentCommitmentSubmissionV2", map[string]any{"protocolVersion": version()})
	// EnrollmentReceiptV2 is the receipt of a version 2 claim, named after
	// device authentication v2.
	extend("EnrollmentReceiptV2", "EnrollmentCommitmentReceiptV2", map[string]any{
		"protocolVersion": version(),
		"enrolledAt":      seconds(), "sessionIdleExpiresAt": seconds(), "sessionAbsoluteExpiresAt": seconds(),
	})

	challenge := paths["/agent/v1/enrollment/challenges"].(map[string]any)["post"].(map[string]any)
	proposal := content(challenge["requestBody"])["schema"].(map[string]any)
	proposal["oneOf"] = append(proposal["oneOf"].([]map[string]any), ref("EnrollmentPlatformPrefixProposalV2"))
	issued := content(challenge["responses"].(map[string]any)["200"])
	issued["schema"] = map[string]any{"oneOf": []map[string]any{ref("EnrollmentCommitmentChallengeV1"), ref("EnrollmentCommitmentChallengeV2")}}

	completion := paths["/agent/v1/enrollment/complete"].(map[string]any)["post"].(map[string]any)
	completion["description"] = completion["description"].(string) + " A version 3 claim uses enrollment-commitment-v2 and gets a receipt that repeats its platform and custody."
	submission := content(completion["requestBody"])["schema"].(map[string]any)
	submission["oneOf"] = append(submission["oneOf"].([]map[string]any), ref("EnrollmentCommitmentSubmissionV2"))
	answer := content(completion["responses"].(map[string]any)["200"])["schema"].(map[string]any)
	answers := answer["oneOf"].([]map[string]any)
	for _, first := range answers[:len(answers):len(answers)] {
		answers = append(answers, openAPIObjectWith(first, map[string]any{"receipt": ref("EnrollmentCommitmentReceiptV2")}))
	}
	answer["oneOf"] = answers
}

func openAPIEnrollmentPlatform() map[string]any {
	return map[string]any{"type": "string", "enum": []string{"macos", "linux"}}
}

func openAPIEnrollmentCustody() map[string]any {
	macOS, linux := endpoint.EnrollmentCustodyFor("macos"), endpoint.EnrollmentCustodyFor("linux")
	return map[string]any{"type": "string", "enum": []string{macOS, linux}, "description": macOS + " for macos, " + linux + " for linux."}
}

// openAPIObjectWith copies a closed object and requires each given member,
// replacing one of the same name.
func openAPIObjectWith(object, members map[string]any) map[string]any {
	result := maps.Clone(object)
	properties := maps.Clone(object["properties"].(map[string]any))
	required := slices.Clone(object["required"].([]string))
	for _, name := range slices.Sorted(maps.Keys(members)) {
		properties[name] = members[name]
		if !slices.Contains(required, name) {
			required = append(required, name)
		}
	}
	result["properties"], result["required"] = properties, required
	return result
}

func preauthorizedClaimCreatedOpenAPI(uuid, b64 map[string]any) map[string]any {
	return closedOpenAPIObject([]string{"messageType", "protocolVersion", "instanceId", "claimId", "authorizationUseId", "claimSecret", "expiresAt", "proofKind", "challenge", "challengeId", "deviceId", "keyId", "method", "registeredRoute", "issuedAt", "challengeExpiresAt", "bodyDigest"}, map[string]any{"messageType": map[string]any{"const": "preauthorized-claim-created"}, "protocolVersion": map[string]any{"const": 2}, "instanceId": uuid, "claimId": uuid, "authorizationUseId": uuid, "claimSecret": b64, "expiresAt": map[string]any{"type": "integer", "minimum": 0}, "proofKind": map[string]any{"const": "enrollment-key-possession"}, "challenge": b64, "challengeId": uuid, "deviceId": uuid, "keyId": uuid, "method": map[string]any{"const": "POST"}, "registeredRoute": map[string]any{"const": "/agent/v1/enrollment/complete"}, "issuedAt": map[string]any{"type": "integer", "minimum": 0}, "challengeExpiresAt": map[string]any{"type": "integer", "minimum": 0}, "bodyDigest": b64})
}
