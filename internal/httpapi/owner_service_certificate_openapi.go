package httpapi

import (
	"strconv"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// addOwnerServiceCertificateOpenAPI documents the external SCEP service
// certificate routes. The challenge is write-only: it appears only in the save
// request schema and never in a response schema.
func addOwnerServiceCertificateOpenAPI(document map[string]any, limits adminapi.ServiceCertificateLimits, oidcOnly bool) {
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
	text := func(maximum uint64) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	subject := map[string]any{"type": "array", "minItems": 1, "maxItems": limits.SubjectAttributes, "items": closedOpenAPIObject([]string{"type", "value"}, map[string]any{
		"type": map[string]any{"type": "string", "enum": []string{"CN", "O", "OU", "C", "ST", "L"}}, "value": text(limits.TemplateBytes),
	})}
	alt := map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
		"dnsName": text(limits.TemplateBytes), "rfc822Name": text(limits.TemplateBytes), "uniformResourceIdentifier": text(limits.TemplateBytes), "ntPrincipalName": text(limits.TemplateBytes),
	}}
	wifi := closedOpenAPIObject([]string{"ssid", "hidden", "autoJoin"}, map[string]any{
		"ssid": text(limits.SSIDBytes), "hidden": map[string]any{"type": "boolean"}, "autoJoin": map[string]any{"type": "boolean"},
		"trustedServerNames": map[string]any{"type": "array", "maxItems": limits.TrustedServerNames, "uniqueItems": true, "items": text(limits.TrustedServerNameBytes),
			"description": "Accepted authentication server certificate names (TLSTrustedServerNames); * is a wildcard"},
	})
	trustAnchors := map[string]any{"type": "array", "maxItems": limits.TrustAnchors, "uniqueItems": true,
		"items":       map[string]any{"type": "string", "contentEncoding": "base64", "minLength": 1, "maxLength": (limits.TrustAnchorBytes + 2) / 3 * 4},
		"description": "DER-encoded self-signed CA certificates, base64. Delivered as trusted root payloads before the identity and pinned by the Wi-Fi (PayloadCertificateAnchorUUID)"}
	vpn := closedOpenAPIObject([]string{"name", "remoteAddress", "remoteIdentifier", "localIdentifier"}, map[string]any{
		"name": text(limits.VPNFieldBytes), "remoteAddress": text(limits.VPNFieldBytes), "remoteIdentifier": text(limits.VPNFieldBytes), "localIdentifier": text(limits.VPNFieldBytes),
	})
	settings := map[string]any{
		"displayName": text(limits.DisplayNameBytes),
		"builtIn":     map[string]any{"type": "boolean", "description": "Use the active service CA for device-channel SCEP or attested ACME. Send an empty caUrl, issuerOwner BrewMDM and no challenge. ACME requires a hardware-bound EC signing key, attestation and no custom extended key usages."},
		"issuerOwner": map[string]any{"type": "string", "minLength": 1, "maxLength": limits.DisplayNameBytes, "description": "Who operates the CA"},
		"caUrl":       map[string]any{"type": "string", "format": "uri", "maxLength": limits.CAURLBytes},
		"subject":     subject, "subjectAltName": alt,
		"keySize":  map[string]any{"type": "integer", "minimum": 192, "maximum": limits.ACMERSAKeySizeMaximum, "description": "SCEP: 2048 or 4096 (RSA). ACME RSA: a multiple of 8 from " + strconv.FormatUint(limits.ACMERSAKeySizeMinimum, 10) + " to " + strconv.FormatUint(limits.ACMERSAKeySizeMaximum, 10) + "; ACME ECSECPrimeRandom: 192, 256, 384 or 521, and 256 or 384 when hardware-bound"},
		"keyUsage": map[string]any{"type": "integer", "enum": []int{1, 4, 5}, "description": "Apple SCEP Key Usage or ACME UsageFlags: 1 signing, 4 encryption, 5 both. A configuration with Wi-Fi or VPN needs signing (1 or 5)"},
		"issuer":   map[string]any{"type": "string", "enum": []string{"scep", "acme"}, "description": "scep (the default when omitted) or acme. For external acme, caUrl is the ACME directory URL (https only) and the write-only challenge is the ACME client identifier. The device talks directly to the CA"},
		"acme": closedOpenAPIObject([]string{"keyType", "hardwareBound", "attest"}, map[string]any{
			"keyType":       map[string]any{"type": "string", "enum": []string{"RSA", "ECSECPrimeRandom"}},
			"hardwareBound": map[string]any{"type": "boolean", "description": "The device generates the key in its Secure Enclave; needs ECSECPrimeRandom 256 or 384, and macOS 14 on a Mac"},
			"attest":        map[string]any{"type": "boolean", "description": "Managed Device Attestation to the ACME server; needs hardwareBound"},
			"extendedKeyUsage": map[string]any{"type": "array", "maxItems": limits.ExtendedKeyUsages, "uniqueItems": true,
				"items": map[string]any{"type": "string", "pattern": "^[0-2](\\.(0|[1-9][0-9]*))+$", "maxLength": limits.ExtendedKeyUsageBytes}, "description": "Requested extended key usage OIDs in dotted notation"},
		}),
		"validityDays":        map[string]any{"type": "integer", "minimum": 1, "maximum": limits.ValidityDaysMaximum},
		"renewalWindowDays":   map[string]any{"type": "integer", "minimum": limits.RenewalWindowDaysMinimum, "maximum": limits.RenewalWindowDaysMaximum},
		"trustAnchors":        trustAnchors,
		"wifi":                wifi,
		"vpn":                 vpn,
		"soleManagementRoute": map[string]any{"type": "boolean", "description": "Only on the device channel"},
		"channel":             map[string]any{"type": "string", "enum": []string{"device", "user"}, "description": "device (the default when omitted): the device channel of a Mac, iPhone or iPad device enrolment. user: the macOS user channel of a Mac device enrolment, which puts the identity in that user's keychain; never User Enrollment. Only a user-channel configuration may use {{user_short_name}} and {{user_email}}"},
	}
	settingsRequired := []string{"displayName", "caUrl", "subject", "subjectAltName", "keySize", "keyUsage", "validityDays", "renewalWindowDays", "soleManagementRoute"}
	groupIDs := map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "format": "uuid"}}
	saveProperties := map[string]any{
		"groupIds":                     groupIDs,
		"challenge":                    map[string]any{"type": "string", "minLength": 1, "maxLength": limits.ChallengeBytes, "writeOnly": true, "description": "Write-only secret: the SCEP challenge, or for acme the client identifier, a template that may name the device variables. Sealed at rest, delivered only at device delivery time, never returned. Omit to keep the current one."},
		"recoveryBoundaryAcknowledged": map[string]any{"type": "boolean", "description": "Must be true when the revision declares soleManagementRoute or leaves a boundary the previous revision declared (drops the Wi-Fi, changes its SSID, clears the declaration or narrows its server trust)"},
	}
	for key, value := range settings {
		saveProperties[key] = value
	}
	saveProperties["caUrl"] = map[string]any{"type": "string", "maxLength": limits.CAURLBytes, "description": "External CA HTTPS URL, or empty for the built-in CA"}
	schemas["MDMServiceCertificateSaveV1"] = closedOpenAPIObject(append(append([]string(nil), settingsRequired...), "issuerOwner", "recoveryBoundaryAcknowledged"), saveProperties)
	delivery := closedOpenAPIObject([]string{"enrolmentId", "channel", "state", "generation", "revision"}, map[string]any{
		"enrolmentId":       map[string]any{"type": "string", "format": "uuid", "description": "The enrolment holding the delivery: a device enrolment, or the macOS user-channel enrolment of a user-channel delivery"},
		"channel":           map[string]any{"type": "string", "enum": []string{"device", "user"}},
		"deviceName":        map[string]any{"type": "string", "description": "Device name from inventory or its correlated agent, when known"},
		"observedAt":        map[string]any{"type": "string", "format": "date-time", "description": "When the command outcome was observed"},
		"deviceEnrolmentId": map[string]any{"type": "string", "format": "uuid", "description": "For a user-channel delivery, the device enrolment of the same Mac"},
		"state": map[string]any{"type": "string", "enum": []string{"install-pending", "installed", "install-failed", "renewal-due", "renewal-pending", "renewal-failed", "issuer-unavailable", "expired", "revoked", "awaiting-install", "waiting-for-channel", "withdrawal-pending", "withdrawal-failed", "withdrawn", "withdrawal-held"},
			"description": "issuer-unavailable: the device reported that the external CA could not be reached or gave no usable answer. An installed certificate stays in service until it expires"},
		"generation": map[string]any{"type": "integer", "minimum": 0, "description": "Zero until the first command is queued"}, "revision": map[string]any{"type": "integer", "minimum": 1},
		"installedRevision": map[string]any{"type": "integer", "minimum": 1},
		"installedAt":       map[string]any{"type": "string", "format": "date-time"}, "renewalDueAt": map[string]any{"type": "string", "format": "date-time"}, "expiresAt": map[string]any{"type": "string", "format": "date-time"},
		"outstandingBuiltIn":      map[string]any{"type": "boolean", "description": "An unexpired, unrevoked built-in certificate was issued for this enrolment and configuration, regardless of install acknowledgement"},
		"revokedAt":               map[string]any{"type": "string", "format": "date-time", "description": "When an Owner or Admin revoked built-in certificates or recorded external CA revocation; renewal stops until redelivery"},
		"nextRetryAt":             map[string]any{"type": "string", "format": "date-time", "description": "Earliest retry time for a failed group install, withdrawal or renewal"},
		"acknowledgementRequired": map[string]any{"type": "boolean", "description": "Delivering the latest revision leaves the recovery boundary this device's installed revision declared"},
	})
	schemas["MDMServiceCertificateDeliveryV1"] = delivery
	schemas["MDMServiceCertificateSummaryV1"] = closedOpenAPIObject([]string{"id", "slug", "revision", "profileIdentifier", "channel", "settings", "challengeConfigured", "updatedAt", "deliveries"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "slug": map[string]any{"type": "string", "pattern": `^[a-z0-9][a-z0-9-]{0,62}$`},
		"revision": map[string]any{"type": "integer", "minimum": 1}, "profileIdentifier": map[string]any{"type": "string"},
		"channel":             map[string]any{"type": "string", "enum": []string{"device", "user"}, "description": "The channel the latest revision is delivered on: the device channel of a Mac, iPhone or iPad device enrolment, or the macOS user channel of a Mac device enrolment; never User Enrollment"},
		"settings":            closedOpenAPIObject(settingsRequired, settings),
		"challengeConfigured": map[string]any{"type": "boolean", "description": "Whether a challenge is held; the value is never returned"},
		"recoveryBoundary":    map[string]any{"type": "string", "enum": []string{"sole-management-route"}},
		"updatedAt":           map[string]any{"type": "string", "format": "date-time"},
		"deliveries":          map[string]any{"type": "array", "items": endpointLogRef("MDMServiceCertificateDeliveryV1")},
		"groupAssignment":     closedOpenAPIObject([]string{"revision", "groupIds"}, map[string]any{"revision": map[string]any{"type": "integer", "minimum": 1}, "groupIds": groupIDs}),
	})
	schemas["MDMServiceCertificatesV1"] = closedOpenAPIObject([]string{"format", "configurations"}, map[string]any{
		"format":         map[string]any{"const": ServiceCertificatesFormat},
		"configurations": map[string]any{"type": "array", "maxItems": limits.Configurations, "items": endpointLogRef("MDMServiceCertificateSummaryV1")},
	})
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"}
	fetch := []map[string]any{
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	origin := map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must be the console origin"}
	slug := map[string]any{"name": "slug", "in": "path", "required": true, "schema": map[string]any{"type": "string", "pattern": `^[a-z0-9][a-z0-9-]{0,62}$`}}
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
	body := "At most " + strconv.FormatUint(limits.RequestBytes, 10) + " bytes (requestBytes)"
	saveProof := "Needs a fresh native Owner or Admin session (a passkey step-up: a save seals the challenge or binds the sealed one to the new settings)."
	routineProof := "Needs a native Owner or Admin session; no passkey step-up."
	if oidcOnly {
		saveProof = "The signed-in Owner or Admin must recently confirm with the identity provider: a save seals the challenge or binds the sealed one to the new settings."
		routineProof = "Needs a current Owner or Admin session; no separate confirmation."
	}
	paths["/api/v1/mdm/service-certificates"] = map[string]any{"get": map[string]any{
		"description": "List service certificate configurations and their delivery states. The challenge is never returned.",
		"security":    ownerSecurity, "parameters": append([]map[string]any{csrf}, fetch...),
		"responses": errorsFor(map[string]any{"200": map[string]any{"description": "Configurations", "content": map[string]any{"application/json": map[string]any{"schema": endpointLogRef("MDMServiceCertificatesV1")}}}}),
	}}
	paths["/api/v1/mdm/service-certificates/{slug}"] = map[string]any{"put": map[string]any{
		"description": "Save a new immutable configuration revision. With operations.create, send groupIds to publish this revision, send an empty array to clear the assignment, or omit groupIds to keep the published revision. " + saveProof + " Idempotency-Key is rejected.",
		"security":    ownerSecurity, "parameters": append([]map[string]any{csrf, origin, slug}, fetch...),
		"requestBody": map[string]any{"required": true, "description": body, "content": map[string]any{"application/json": map[string]any{"schema": endpointLogRef("MDMServiceCertificateSaveV1")}}},
		"responses":   errorsFor(map[string]any{"200": map[string]any{"description": "The stored revision, value-free", "content": map[string]any{"application/json": map[string]any{"schema": endpointLogRef("MDMServiceCertificateSummaryV1")}}}, "409": endpointLogErrorResponse("Configuration limit reached or a selected group no longer exists")}),
	}}
	paths["/api/v1/mdm/service-certificates/{slug}/revocations"] = map[string]any{"post": map[string]any{
		"description": "Revoke built-in certificates for the pair or record that the external CA revoked the certificate one enrolment's newest installed generation carries. Nothing is sent to the device; automatic renewal of that generation stops until the configuration is delivered again. " + routineProof + " Idempotency-Key is rejected.",
		"security":    ownerSecurity, "parameters": append([]map[string]any{csrf, origin, slug}, fetch...),
		"requestBody": map[string]any{"required": true, "description": body, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"enrolmentId"}, map[string]any{"enrolmentId": map[string]any{"type": "string", "format": "uuid"}})}}},
		"responses":   errorsFor(map[string]any{"200": map[string]any{"description": "Recorded", "content": map[string]any{"application/json": map[string]any{"schema": endpointLogRef("MDMServiceCertificateDeliveryV1")}}}, "404": endpointLogErrorResponse("Configuration not found"), "409": endpointLogErrorResponse("No outstanding built-in certificate or unrevoked installation on that enrolment")}),
	}}
	paths["/api/v1/mdm/service-certificates/{slug}/deliveries"] = map[string]any{"post": map[string]any{
		"description": "Queue the configuration's latest revision to one Mac, iPhone or iPad device enrolment (never User Enrollment) as one profile. A user-channel configuration goes to the Mac's one current user channel: name the Mac's device enrolment, or the user-channel enrolment when the Mac has several. The profile is (trusted roots, then the identity, then its Wi-Fi and VPN). The payloads must be admitted by Apple's schema for that enrolment, including its OS version and supervision. " + routineProof + " Idempotency-Key is rejected.",
		"security":    ownerSecurity, "parameters": append([]map[string]any{csrf, origin, slug}, fetch...),
		"requestBody": map[string]any{"required": true, "description": body, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"enrolmentId", "recoveryBoundaryAcknowledged"}, map[string]any{"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "recoveryBoundaryAcknowledged": map[string]any{"type": "boolean", "description": "Must be true when the delivery's acknowledgementRequired is set"}})}}},
		"responses":   errorsFor(map[string]any{"202": map[string]any{"description": "Queued", "content": map[string]any{"application/json": map[string]any{"schema": endpointLogRef("MDMServiceCertificateDeliveryV1")}}}, "400": endpointLogErrorResponse("Invalid request; parameter deviceTemplateValues when the device or user does not report a value the templates name, userChannel when a user-channel configuration names a Mac with no current user channel, userChannelEnrolment when the Mac has several and the request must name one"), "404": endpointLogErrorResponse("Configuration not found"), "409": endpointLogErrorResponse("Delivery pending or target not eligible")}),
	}}
}
