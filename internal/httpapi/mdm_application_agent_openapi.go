package httpapi

import (
	"fmt"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// mdmApplicationIdempotencyParameter is the optional key both delivery routes
// share. Its bounds come from the published limits file.
func mdmApplicationIdempotencyParameter() map[string]any {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		panic(err)
	}
	return map[string]any{"name": "Idempotency-Key", "in": "header", "required": false,
		"schema":      map[string]any{"type": "string", "minLength": limits.IdempotencyKeyMinimumASCIIBytes, "maxLength": limits.IdempotencyKeyMaximumASCIIBytes, "pattern": "^[!-~]+$"},
		"description": fmt.Sprintf("Optional, shared with POST /api/v1/mdm/applications: one visible ASCII value of %d to %d bytes, scoped to the requester (a browser user, or one agent credential). For a requester who still has software.manage authority, replaying a key with the same request returns the original 202 receipt and queues nothing new; the same key with a different request, or on the other delivery route, is a 409 and queues nothing. Without a key each authorised request queues a new delivery.", limits.IdempotencyKeyMinimumASCIIBytes, limits.IdempotencyKeyMaximumASCIIBytes)}
}

// addMDMApplicationAgentOpenAPI documents the explicit agent delivery operation.
// Both delivery routes decode the same request. They return different receipts.
func addMDMApplicationAgentOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}

	sha := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	canonicalID := map[string]any{"type": "string", "format": "uuid"}
	nullableID := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	schemas["MDMAgentDeliveryRequest"] = closedOpenAPIObject([]string{"enrolmentId", "packageUrl", "sha256", "size", "chunkSize", "chunkSHA256s", "bundleIdentifier", "expectedVersion"}, map[string]any{
		"enrolmentId":      canonicalID,
		"packageUrl":       map[string]any{"type": "string", "format": "uri", "description": "Operator-chosen HTTPS package URL; the enrolled Mac fetches it directly."},
		"sha256":           sha,
		"size":             map[string]any{"type": "integer", "minimum": 1},
		"chunkSize":        map[string]any{"type": "integer", "minimum": 0},
		"chunkSHA256s":     map[string]any{"type": "array", "items": sha},
		"bundleIdentifier": map[string]any{"type": "string", "minLength": 1, "maxLength": 255},
		"expectedVersion":  map[string]any{"type": "string", "minLength": 1, "maxLength": 255},
	})
	schemas["MDMAgentDeliveryReceipt"] = closedOpenAPIObject([]string{"id", "route", "commandUuid", "declarationId", "manifestUrl", "bundleIdentifier", "expectedVersion", "state", "requestedAt"}, map[string]any{
		"id":               canonicalID,
		"route":            map[string]any{"type": "string", "enum": []string{"declaration", "command"}},
		"commandUuid":      nullableID,
		"declarationId":    nullableID,
		"manifestUrl":      map[string]any{"type": "string", "format": "uri"},
		"bundleIdentifier": map[string]any{"type": "string"},
		"expectedVersion":  map[string]any{"type": "string"},
		"state":            map[string]any{"type": "string", "enum": []string{"declared", "pending", "held"}},
		"requestedAt":      map[string]any{"type": "string", "format": "date-time"},
	})

	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	parameters := []map[string]any{
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie."},
		{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Must equal the configured canonical HTTPS console origin."},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		mdmApplicationIdempotencyParameter(),
	}
	operation := map[string]any{
		"summary": "Deliver the agent package to an enrolled Mac",
		"description": "Records the trusted operator's explicit assertion that this package is the agent; the package URL, hashes, bundle identifier and expected version are operator supplied and are not server-verified. " +
			"The route is chosen from canonical enrolment evidence, not configuration. Every agent delivery first needs a macOS device-channel system enrolment with known supervision (otherwise 400) and a current-generation acknowledged DeviceInformation IsSupervised witness (otherwise 503). " +
			"Then an unsupervised enrolment keeps the InstallEnterpriseApplication command (route command, state pending); a supervised enrolment on macOS 26 or later with DDM enabled and the package configuration advertised receives a desired com.apple.configuration.package declaration (route declaration, state declared, no command). " +
			"A supervised enrolment that does not qualify is refused and never falls back to the command: 400 when the OS version does not support the package declaration, a non-retryable 409 when declarative management is not enabled, or 503 when the capability is not advertised or the declaration adapter is absent. " +
			"A receipt is acknowledgement of intent only, never evidence that the agent is installed. A new version with different package bytes replaces the prior declaration pair for the same enrolment and bundle, without uninstalling the package or removing its receipts. Retrying the exact current package needs a current confirmed failure for that declaration. " +
			"Requires a credential-backed browser session holding software.manage (Owner or Admin), the paired session/CSRF cookies and X-CSRF-Token; the enrolment must hold issued access rights covering the install and installed-application query (a missing rights row is 404, a mask lacking either right is 403). An optional Idempotency-Key, shared with the generic route, returns the original receipt for an exact replay, including after replacement. Each accepted delivery appends one mdm.application.delivery-requested audit event attributed to the requester. Requests have no query string. " +
			"Fresh-Mac sequence: the same route delivers the BrewMDM preparation package (a bundle identifier ending .homebrew-preparation) and Homebrew's official installer (sh.brew.homebrew), and the agent follows them. A Homebrew delivery must equal the installer approved in Settings (mdm.homebrewInstaller.pin): Homebrew's own release download URL for that version, its SHA-256 and size, and one whole-file chunk of that digest; it needs the declaration route and a preparation package requested since the Mac last enrolled, otherwise a non-retryable 409. On a supervised Mac, Homebrew requested before the preparation package is reported installed, or the agent requested before a requested Homebrew is reported installed, is accepted as state held (route declaration, no declaration yet) and published by the server, under the same delivery id, once the Mac's package status reports the step before it installed. A new request for the same step replaces a held one.",
		"x-capability": "software.manage",
		"security":     security,
		"parameters":   parameters,
		"requestBody":  map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMAgentDeliveryRequest"}}}},
		"responses": map[string]any{
			"202": map[string]any{"description": "Accepted", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMAgentDeliveryReceipt"}}}},
			"400": map[string]any{"description": "Invalid request, or enrolment evidence that cannot support an agent delivery (not a macOS device-channel system enrolment, unknown supervision, or a supervised OS version without the package declaration)"},
			"401": map[string]any{"description": "Invalid browser session or CSRF"},
			"403": map[string]any{"description": "software.manage authority missing, or issued access-rights mask lacks the install or installed-application query right"},
			"404": map[string]any{"description": "Unknown, disabled or checked-out enrolment, or no issued access-rights row"},
			"409": map[string]any{"description": "Declarative management is not enabled for the supervised enrolment, the proposed replacement or retry does not qualify, the previous declaration pair is inconsistent, or an Idempotency-Key was reused for a different request"},
			"503": map[string]any{"description": "Agent delivery unavailable: no current-generation supervision witness, or a supervised enrolment whose capability is not advertised or whose declaration adapter is absent"},
		},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
	paths[mdmApplicationAgentPath] = map[string]any{"post": operation}
}

// addMDMApplicationDeliveriesOpenAPI documents the browser read of one
// enrolment's enterprise package deliveries.
func addMDMApplicationDeliveriesOpenAPI(document map[string]any) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	nullableTimestamp := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	schemas["MDMApplicationDelivery"] = closedOpenAPIObject([]string{"id", "purpose", "bundleIdentifier", "expectedVersion", "packageSha256", "packageSize", "requestedByUserId", "queued", "acknowledgement", "verification"}, map[string]any{
		"id":                map[string]any{"type": "string", "format": "uuid"},
		"purpose":           map[string]any{"type": "string", "enum": []string{"application", "agent"}, "description": "agent when the operator asserted the package is the BrewMDM agent."},
		"bundleIdentifier":  map[string]any{"type": "string"},
		"expectedVersion":   map[string]any{"type": "string"},
		"packageSha256":     map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"},
		"packageSize":       map[string]any{"type": "integer", "minimum": 1},
		"requestedByUserId": map[string]any{"type": []string{"string", "null"}, "format": "uuid", "description": "Null for deliveries recorded before requesters were stored."},
		"queued": closedOpenAPIObject([]string{"at", "command"}, map[string]any{
			"at":      timestamp,
			"command": map[string]any{"type": "string", "enum": []string{"queued", "sent", "answered", "failed", "parked", "cancelled", "requester-ended", "unknown"}, "description": "The queue entry's state; unknown once a later MDM Authenticate removed it."},
		}),
		"acknowledgement": closedOpenAPIObject([]string{"state", "at", "deviceStatus"}, map[string]any{
			"state":        map[string]any{"type": "string", "enum": []string{"awaiting", "acknowledged", "refused"}, "description": "acknowledged means the Mac accepted the command for validation. It never means installed."},
			"at":           nullableTimestamp,
			"deviceStatus": nullableString,
		}),
		"verification": closedOpenAPIObject([]string{"state", "at", "deadline", "attempts", "observedVersion", "observedAt"}, map[string]any{
			"state":           map[string]any{"type": "string", "enum": []string{"not-started", "checking", "installed", "not-verified"}, "description": "installed only when a fresh InstalledApplicationList answer after acknowledgement listed the expected bundle at the expected version. not-verified means the bounded checks ended without that."},
			"at":              nullableTimestamp,
			"deadline":        nullableTimestamp,
			"attempts":        map[string]any{"type": "integer", "minimum": 0, "maximum": 3},
			"observedVersion": nullableString,
			"observedAt":      nullableTimestamp,
		}),
	})
	schemas["MDMApplicationDeliveries"] = closedOpenAPIObject([]string{"enrolmentId", "items", "truncated"}, map[string]any{
		"enrolmentId": map[string]any{"type": "string", "format": "uuid"},
		"items":       map[string]any{"type": "array", "maxItems": limits.PageItems, "items": map[string]any{"$ref": "#/components/schemas/MDMApplicationDelivery"}},
		"truncated":   map[string]any{"type": "boolean"},
	})
	operation := map[string]any{
		"summary":      "Read an enrolment's enterprise package deliveries",
		"description":  fmt.Sprintf("Requires a live browser session holding fleet.read and the paired CSRF cookie and X-CSRF-Token, GET included. No body, query, Content-Type or Idempotency-Key. Newest first, at most %d, truncated when older ones exist. Each delivery reports three separate facts: queued (the server's queue entry), acknowledgement (what the Mac answered to InstallEnterpriseApplication) and verification (a fresh inventory answer after acknowledgement). An acknowledgement is never installation. The package download URL is not returned. observedVersion is what the latest verification answer reported for the bundle; observedAt with a null version means that answer reported none. A package with no inventoried app bundle cannot be verified and ends not-verified. Deliveries made through the agent declaration route are not listed here.", limits.PageItems),
		"x-capability": "fleet.read",
		"security":     []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie."},
		},
		"responses": map[string]any{
			"200": map[string]any{"description": "Deliveries", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMApplicationDeliveries"}}}},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Invalid browser session or CSRF"},
			"403": map[string]any{"description": "fleet.read required"},
			"404": map[string]any{"description": "Unknown enrolment"},
			"503": map[string]any{"description": "Unavailable"},
		},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})
	operation["parameters"] = browserSessionParameters(operation["parameters"], false)
	paths[mdmApplicationDeliveriesPath] = map[string]any{"get": operation}
}
