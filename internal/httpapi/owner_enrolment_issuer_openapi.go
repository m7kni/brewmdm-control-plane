package httpapi

import (
	"strconv"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// enrolmentIssuerResultCodes is the closed vocabulary of the connection test.
// A caller never sees anything else the CA said.
var enrolmentIssuerResultCodes = []string{"ok", "dns", "connect", "tls", "timeout", "http-status", "not-scep", "capabilities", "ca-untrusted"}

// addOwnerEnrolmentIssuerOpenAPI documents the external enrolment identity
// issuer routes. The challenge and the URL are write-only: no schema returns
// either.
func addOwnerEnrolmentIssuerOpenAPI(document map[string]any, limits adminapi.EnrolmentIssuerLimits, oidcOnly bool) {
	if document == nil {
		return
	}
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	ownerSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	text := map[string]any{"type": "string"}
	result := map[string]any{"type": "string", "enum": enrolmentIssuerResultCodes, "description": "ok, or why the CA could not be used. No response body, header or error text from the CA is ever returned"}
	schemas["MDMEnrolmentIssuerV1"] = closedOpenAPIObject([]string{"id", "state", "displayName", "urlScheme", "urlHost", "trustAnchorSubject", "trustAnchorSha256", "intermediates", "trustNotAfter", "savedAt"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "state": map[string]any{"type": "string", "enum": []string{"draft", "active", "retired"}},
		"displayName": text, "urlScheme": map[string]any{"type": "string", "enum": []string{"http", "https"}},
		"urlHost":            map[string]any{"type": "string", "description": "Host and port of the CA. The rest of the URL is stored sealed and never returned"},
		"trustAnchorSubject": map[string]any{"type": "string", "description": "Subject of the uploaded root certificate"},
		"trustAnchorSha256":  map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "SHA-256 of the uploaded root certificate"},
		"intermediates":      map[string]any{"type": "integer", "minimum": 0},
		"trustNotAfter":      map[string]any{"type": "string", "format": "date-time", "description": "The earliest expiry in the uploaded chain"},
		"savedAt":            timestamp, "activatedAt": timestamp,
	})
	schemas["MDMEnrolmentIssuerStatusV1"] = closedOpenAPIObject([]string{"format", "newIdentities", "expiryWarningDays", "chainWarnings"}, map[string]any{
		"expiryWarningDays": map[string]any{"type": "integer", "minimum": 1, "description": "The saved certificate expiry warning, mdm.inventory.certificateExpiryThresholdDays"},
		"chainWarnings": map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "enum": []string{"active", "built-in", "draft"}},
			"description": "The chains that hold a certificate which has expired or expires within expiryWarningDays"},
		"format": map[string]any{"const": EnrolmentIssuerFormat},
		"newIdentities": closedOpenAPIObject([]string{"scep", "acme"}, map[string]any{
			"scep": map[string]any{"type": "string", "enum": []string{"built-in", "external"}, "description": "Where a new SCEP enrolment identity comes from now: external while an external issuer is active"},
			"acme": map[string]any{"const": "built-in", "description": "Hardware-attested ACME identities always come from the built-in CA"},
		}),
		"builtIn": closedOpenAPIObject([]string{"issuerSubject", "rootSubject", "rootSha256", "notAfter"}, map[string]any{
			"issuerSubject": map[string]any{"type": "string", "description": "Subject of the built-in CA's issuing certificate"},
			"rootSubject":   map[string]any{"type": "string", "description": "Subject of the built-in CA's root certificate"},
			"rootSha256":    map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "SHA-256 of the built-in CA's root certificate"},
			"notAfter":      map[string]any{"type": "string", "format": "date-time", "description": "The earliest expiry in the built-in CA's hierarchy, intermediates and root included"},
		}),
		"draft": endpointLogRef("MDMEnrolmentIssuerV1"), "active": endpointLogRef("MDMEnrolmentIssuerV1"),
		"health": closedOpenAPIObject([]string{"unavailable", "consecutiveFailures"}, map[string]any{
			"unavailable":         map[string]any{"type": "boolean", "description": "The CA failed " + strconv.FormatUint(limits.FailuresBeforeUnavailable, 10) + " or more attempts in a row (failuresBeforeUnavailable)"},
			"consecutiveFailures": map[string]any{"type": "integer", "minimum": 0},
			"lastIssuedAt":        timestamp, "lastIssuedLifetimeSeconds": map[string]any{"type": "integer", "minimum": 1},
			"lastFailureAt": timestamp, "lastFailureCause": text,
		}),
	})
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"}
	fetch := []map[string]any{
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	origin := map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must be the console origin"}
	errorsFor := func(extra map[string]any) map[string]any {
		responses := map[string]any{
			"400": endpointLogErrorResponse("Invalid request"), "401": endpointLogErrorResponse("Unauthorized"),
			"403": endpointLogErrorResponse("Forbidden"), "503": endpointLogErrorResponse("Unavailable"),
		}
		for key, value := range extra {
			responses[key] = value
		}
		return responses
	}
	jsonResponse := func(description string, schema map[string]any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	read := append([]map[string]any{csrf}, fetch...)
	write := append([]map[string]any{csrf, origin}, fetch...)
	body := "At most " + strconv.FormatUint(limits.RequestBytes, 10) + " bytes (requestBytes)"
	empty := map[string]any{"required": true, "description": body, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{}, map[string]any{})}}}
	proof := "Needs a fresh native Owner or Admin session (a passkey step-up)."
	if oidcOnly {
		proof = "The signed-in Owner or Admin must recently confirm with the identity provider."
	}
	proof += " A full-access agent credential needs no confirmation. Idempotency-Key is rejected."
	paths["/api/v1/mdm/enrolment-issuer"] = map[string]any{"get": map[string]any{
		"description": "Read where enrolment identities come from: the built-in CA, or the operator's own CA reached over SCEP. Devices only ever talk to BrewMDM.",
		"security":    ownerSecurity, "parameters": read,
		"responses": errorsFor(map[string]any{"200": jsonResponse("The issuer status", endpointLogRef("MDMEnrolmentIssuerStatusV1"))}),
	}}
	paths["/api/v1/mdm/enrolment-issuer/external"] = map[string]any{"put": map[string]any{
		"description": "Save a draft external issuer, replacing any draft. A draft changes nothing until it is activated. " + proof,
		"security":    ownerSecurity, "parameters": write,
		"requestBody": map[string]any{"required": true, "description": body, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"displayName", "url", "caCertificatesPem"}, map[string]any{
			"displayName":       map[string]any{"type": "string", "minLength": 1, "maxLength": limits.DisplayNameCharacters},
			"url":               map[string]any{"type": "string", "format": "uri", "writeOnly": true, "maxLength": limits.URLBytes, "description": "The CA's SCEP URL, http or https, with no query or fragment. A private address is allowed; a loopback or link-local address and this server's own origins are not"},
			"caIdentifier":      map[string]any{"type": "string", "maxLength": limits.CAIdentifierBytes, "description": "Sent as the SCEP message parameter when the CA needs one"},
			"challenge":         map[string]any{"type": "string", "writeOnly": true, "maxLength": limits.ChallengeBytes, "description": "The CA's static challenge. Leave it out or blank to keep the stored one"},
			"caCertificatesPem": map[string]any{"type": "string", "minLength": 1, "description": "PEM CERTIFICATE blocks: exactly one self-signed root and any intermediates, at most " + strconv.FormatUint(limits.ChainCertificates, 10) + " certificates (chainCertificates) of at most " + strconv.FormatUint(limits.CertificateBytes, 10) + " DER bytes each (certificateBytes), none expired"},
		})}}},
		"responses": errorsFor(map[string]any{"200": jsonResponse("The draft", endpointLogRef("MDMEnrolmentIssuerV1"))}),
	}}
	paths["/api/v1/mdm/enrolment-issuer/external/test"] = map[string]any{"post": map[string]any{
		"description": "Test the connection to the draft's CA, or to the active issuer's when there is no draft: read its capabilities and certificates and check them against the uploaded chain. No certificate is requested. Idempotency-Key is rejected.",
		"security":    ownerSecurity, "parameters": write, "requestBody": empty,
		"responses": errorsFor(map[string]any{"200": jsonResponse("The test result", closedOpenAPIObject([]string{"result"}, map[string]any{"result": result})), "404": endpointLogErrorResponse("No draft and no active issuer")}),
	}}
	paths["/api/v1/mdm/enrolment-issuer/external/activation"] = map[string]any{
		"post": map[string]any{
			"description": "Test the draft and, when the test passes, make it the active issuer, retiring the one it replaces. New SCEP enrolment identities then come from its CA; identities already issued are untouched and move at their next renewal. A failed test changes nothing and is reported in result. " + proof,
			"security":    ownerSecurity, "parameters": write, "requestBody": empty,
			"responses": errorsFor(map[string]any{"200": jsonResponse("The test result and the issuer: active when result is ok, still the draft otherwise", closedOpenAPIObject([]string{"result", "issuer"}, map[string]any{
				"result": result, "issuer": endpointLogRef("MDMEnrolmentIssuerV1"),
			})), "409": endpointLogErrorResponse("No draft, or it changed meanwhile")}),
		},
		"delete": map[string]any{
			"description": "Retire the active issuer. New enrolment identities return to the built-in CA; identities its CA issued keep working until they are renewed. " + proof,
			"security":    ownerSecurity, "parameters": write,
			"responses": errorsFor(map[string]any{"200": jsonResponse("The retired issuer", endpointLogRef("MDMEnrolmentIssuerV1")), "409": endpointLogErrorResponse("No active issuer")}),
		},
	}
	draftID := map[string]any{"name": "draftId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}, "description": "The saved draft issuer to discard"}
	paths["/api/v1/mdm/enrolment-issuer/external/drafts/{draftId}"] = map[string]any{"delete": map[string]any{
		"description": "Discard the named saved draft issuer without changing the active CA. " + proof,
		"security":    ownerSecurity, "parameters": append([]map[string]any{draftID}, write...),
		"responses": errorsFor(map[string]any{"204": map[string]any{"description": "The draft was discarded"}, "409": endpointLogErrorResponse("No draft, or it changed meanwhile")}),
	}}
	paths["/api/v1/mdm/enrolment-issuer/external/chain"] = map[string]any{"get": map[string]any{
		"description": "Download the uploaded chain, root first: the active issuer's, or the draft's when none is active.",
		"security":    ownerSecurity, "parameters": read,
		"responses": errorsFor(map[string]any{"200": map[string]any{"description": "PEM certificates", "content": map[string]any{"application/x-pem-file": map[string]any{"schema": text}}}, "404": endpointLogErrorResponse("No issuer")}),
	}}
	after := map[string]any{"name": "after", "in": "query", "required": false, "schema": text, "description": "The next value of the page before. No other query parameter is accepted"}
	paths["/api/v1/mdm/enrolment-issuer/external/revocations-due"] = map[string]any{"get": map[string]any{
		"description": "List the unexpired certificates an operator's CA issued that BrewMDM no longer accepts or never did, the longest-lived first. BrewMDM cannot revoke at that CA, so revoke them there. A certificate leaves the list when it expires. A page holds at most " + strconv.FormatUint(limits.RevocationsPage, 10) + " (revocationsPage): read further pages with the after parameter.",
		"security":    ownerSecurity, "parameters": append([]map[string]any{after}, read...),
		"responses": errorsFor(map[string]any{"200": jsonResponse("Certificates to revoke at the CA", closedOpenAPIObject([]string{"items"}, map[string]any{
			"items": map[string]any{"type": "array", "maxItems": limits.RevocationsPage, "items": closedOpenAPIObject([]string{"certificateSha256", "serialNumber", "issuer", "expiresAt", "reason"}, map[string]any{
				"certificateSha256": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"},
				"serialNumber":      map[string]any{"type": "string", "pattern": "^([0-9a-f]{2}){1,20}$", "description": "Hexadecimal. 00 when the CA sent a serial number outside RFC 5280; use the fingerprint"},
				"issuer":            closedOpenAPIObject([]string{"id", "displayName"}, map[string]any{"id": map[string]any{"type": "string", "format": "uuid"}, "displayName": text}),
				"expiresAt":         timestamp,
				"reason": map[string]any{"type": "string", "enum": []string{"superseded", "retired", "revoked", "refused-leaf", "record-failed"},
					"description": "superseded: the device moved to a newer identity. retired: its enrolment was retired. revoked: BrewMDM stopped accepting it. refused-leaf: it failed BrewMDM's checks. record-failed: it could not be recorded. The last two were never delivered"},
			})},
			"next": map[string]any{"type": "string", "description": "Pass as after to read the next page. Absent on the last page"},
		}))}),
	}}
}
