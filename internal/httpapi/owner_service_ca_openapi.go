package httpapi

import (
	"strconv"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// addOwnerServiceCAOpenAPI documents the built-in service CA set-up routes
// (#2948). Every schema is public material: a CSR, certificates and their
// fingerprints. No route takes or returns a private key.
func addOwnerServiceCAOpenAPI(document map[string]any, limits adminapi.ServiceCertificateLimits, oidcOnly bool) {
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
	sha := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	schemas["MDMServiceCAStatusV1"] = closedOpenAPIObject([]string{"state"}, map[string]any{
		"state": map[string]any{"type": "string", "enum": []string{"unconfigured", "pending", "active"}, "description": "active when an issuing CA signs device certificates (a pending request may also exist while it is replaced); pending when only a request waits for its certificate"},
		"pending": closedOpenAPIObject([]string{"id", "requestedAt", "csr"}, map[string]any{
			"id": map[string]any{"type": "string", "format": "uuid"}, "requestedAt": timestamp,
			"csr": map[string]any{"type": "string", "description": "PEM certificate signing request of the instance-generated RSA " + strconv.FormatUint(limits.ServiceCAKeyBits, 10) + "-bit issuing key. Sign it with the offline root as a CA certificate with path length 0 and key usage certificate signing, CRL signing, digital signature and key encipherment"},
		}),
		"active": closedOpenAPIObject([]string{"id", "subject", "notBefore", "notAfter", "sha256Fingerprint", "rootSubject", "rootNotAfter", "rootSha256Fingerprint", "activatedAt", "chain", "crlUrl"}, map[string]any{
			"id": map[string]any{"type": "string", "format": "uuid"}, "subject": map[string]any{"type": "string"},
			"notBefore": timestamp, "notAfter": timestamp, "sha256Fingerprint": sha,
			"rootSubject": map[string]any{"type": "string"}, "rootNotAfter": timestamp, "rootSha256Fingerprint": sha, "activatedAt": timestamp,
			"chain":  map[string]any{"type": "string", "description": "PEM issuing CA then root, for RADIUS, VPN and other relying parties"},
			"crlUrl": map[string]any{"type": "string", "format": "uri", "description": "The issuing CA's public CRL on the device origin"},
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
	status := func(description string) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": endpointLogRef("MDMServiceCAStatusV1")}}}
	}
	body := "At most " + strconv.FormatUint(limits.RequestBytes, 10) + " bytes (requestBytes)"
	proof := "Needs a fresh native Owner or Admin session (a passkey step-up)."
	if oidcOnly {
		proof = "The signed-in Owner or Admin must recently confirm with the identity provider."
	}
	pemCertificate := map[string]any{"type": "string", "minLength": 1, "description": "One PEM CERTIFICATE block of at most " + strconv.FormatUint(limits.ServiceCACertificateBytes, 10) + " DER bytes (serviceCaCertificateBytes)"}
	paths["/api/v1/mdm/service-ca"] = map[string]any{"get": map[string]any{
		"description": "Read the built-in service CA: the pending request's CSR and the active issuing CA with its chain.",
		"security":    ownerSecurity, "parameters": append([]map[string]any{csrf}, fetch...),
		"responses": errorsFor(map[string]any{"200": status("The built-in CA")}),
	}}
	paths["/api/v1/mdm/service-ca/issuing-requests"] = map[string]any{"post": map[string]any{
		"description": "Generate a new issuing key on the instance, seal it under the instance key and return its CSR. Replaces a pending request; an active issuing CA keeps signing until the new one is activated. " + proof + " Idempotency-Key is rejected.",
		"security":    ownerSecurity, "parameters": append([]map[string]any{csrf, origin}, fetch...),
		"requestBody": map[string]any{"required": true, "description": body, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{}, map[string]any{})}}},
		"responses":   errorsFor(map[string]any{"201": status("The pending request")}),
	}}
	paths["/api/v1/mdm/service-ca/issuing-certificate"] = map[string]any{"put": map[string]any{
		"description": "Activate the pending request with the issuing certificate the offline root signed for its key, and that root. The previous issuing CA, if any, signs nothing new but keeps publishing its CRL. " + proof + " Idempotency-Key is rejected.",
		"security":    ownerSecurity, "parameters": append([]map[string]any{csrf, origin}, fetch...),
		"requestBody": map[string]any{"required": true, "description": body, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"issuerCertificate", "rootCertificate"}, map[string]any{
			"issuerCertificate": pemCertificate, "rootCertificate": pemCertificate,
		})}}},
		"responses": errorsFor(map[string]any{"200": status("The active issuing CA"), "404": endpointLogErrorResponse("No pending request"), "409": endpointLogErrorResponse("The pending request changed meanwhile")}),
	}}
}
