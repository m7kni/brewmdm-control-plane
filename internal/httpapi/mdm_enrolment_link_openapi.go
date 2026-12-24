package httpapi

import (
	"fmt"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
)

func addMDMEnrolmentLinksOpenAPI(document map[string]any, portal bool) {
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["AgentCredentialBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	limits := enrolmentlife.EnrolmentLinkLimits()
	id := map[string]any{"type": "string", "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []any{schema, map[string]any{"type": "null"}}}
	}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	options := map[string]any{
		"platform":      map[string]any{"type": "string", "enum": []string{"macOS", "iOS"}, "description": "iOS is the OTA variant for both iPhone and iPad."},
		"expiresAt":     timestamp,
		"maxUses":       map[string]any{"type": "integer", "minimum": 1, "maximum": limits.MaximumUses},
		"requireSignIn": map[string]any{"type": "boolean", "default": false},
	}
	schemas["MDMEnrolmentLinkRequest"] = closedOpenAPIObject([]string{"platform", "expiresAt"}, options)
	schemas["MDMEnrolmentLink"] = closedOpenAPIObject([]string{"id", "platform", "expiresAt", "maxUses", "requireSignIn", "createdAt", "createdBy", "uses", "revokedAt"}, map[string]any{
		"id": id, "platform": options["platform"], "expiresAt": timestamp, "maxUses": nullable(options["maxUses"].(map[string]any)), "requireSignIn": options["requireSignIn"],
		"createdAt": timestamp, "createdBy": id, "uses": map[string]any{"type": "integer", "minimum": 0}, "revokedAt": nullable(timestamp),
	})
	schemas["MDMEnrolmentLinkPage"] = closedOpenAPIObject([]string{"items", "next", "observedAt"}, map[string]any{
		"items": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("MDMEnrolmentLink")}, "next": nullable(id), "observedAt": timestamp,
	})
	shareURL := map[string]any{"type": "string", "format": "uri", "description": "Sensitive bearer is in the URL fragment. Never log or cache it."}
	schemas["MDMEnrolmentLinkCreated"] = closedOpenAPIObject([]string{"link", "shareUrl"}, map[string]any{"link": ref("MDMEnrolmentLink"), "shareUrl": shareURL})
	schemas["MDMEnrolmentLinkReplay"] = closedOpenAPIObject([]string{"link", "shareUrl"}, map[string]any{"link": ref("MDMEnrolmentLink"), "shareUrl": map[string]any{"type": "null"}})
	parameter := func(name, part string, required bool, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": part, "required": required, "schema": schema}
	}
	response := func(description, name string) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": ref(name)}}}
	}
	operation := func(summary string, responses map[string]any) map[string]any {
		return map[string]any{
			"summary": summary, "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}, {"AgentCredentialBearer": []string{}}},
			"responses": responses,
		}
	}
	readHeaders := agentOmitsBrowserHeaders(browserSessionHeaders(false))
	writeHeaders := agentOmitsBrowserHeaders(browserSessionHeaders(true))
	key := parameter("Idempotency-Key", "header", true, map[string]any{"type": "string", "minLength": limits.IdempotencyKeyMinBytes, "maxLength": limits.IdempotencyKeyMaxBytes})
	list := operation("List device enrolment links", map[string]any{"200": response("Metadata only", "MDMEnrolmentLinkPage")})
	list["parameters"] = append(readHeaders, parameter("after", "query", false, id))
	issue := operation("Create a sendable device enrolment link", map[string]any{
		"200": response("Exact replay with metadata only", "MDMEnrolmentLinkReplay"), "201": response("New link with its one-time share URL", "MDMEnrolmentLinkCreated"),
	})
	issue["parameters"] = append(writeHeaders, key)
	issue["description"] = fmt.Sprintf("Expiry must be in the future, no more than %d seconds from creation. Omit maxUses for no download limit. Browser requests must be same-origin. Sign-in uses the existing enrolment portal and its admission rules (portal configured: %t).", limits.MaximumLifetimeSeconds, portal)
	issue["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("MDMEnrolmentLinkRequest")}}}
	revoke := operation("Revoke a device enrolment link", map[string]any{"204": map[string]any{"description": "Link revoked or already revoked"}})
	revoke["parameters"] = append(writeHeaders, key, parameter("linkId", "path", true, id))
	revoke["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{}, map[string]any{})}}}
	for _, op := range []map[string]any{list, issue, revoke} {
		addOpenAPIErrorSchemas(op, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	}
	addOpenAPIErrorSchemas(issue, map[string]string{"409": "invalid-state"})
	addOpenAPIErrorSchemas(revoke, map[string]string{"404": "not-found"})
	paths[mdmEnrolmentLinksPath] = map[string]any{"get": list, "post": issue}
	paths[mdmEnrolmentLinksPath+"/{linkId}/revoke"] = map[string]any{"post": revoke}

	redeem := map[string]any{
		"parameters": []map[string]any{
			browserSiteParameter(),
			parameter("Sec-Fetch-Mode", "header", true, map[string]any{"const": "navigate"}),
			parameter("Origin", "header", true, map[string]any{"description": "The configured origin or the literal null for a form sent without a referrer.", "oneOf": []map[string]any{
				{"type": "string", "format": "uri"}, {"const": "null"},
			}}),
		},
		"summary":     "Download a signed enrolment profile in Safari",
		"description": "Native same-origin form navigation. The invitation bearer is only in the body. A sign-in requirement is checked against the portal session. Successful downloads consume one use and issue a fresh SCEP challenge.",
		"security":    []map[string]any{},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/x-www-form-urlencoded": map[string]any{"schema": closedOpenAPIObject([]string{"token"}, map[string]any{"token": map[string]any{"type": "string", "writeOnly": true}})}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Signed Apple configuration profile", "content": map[string]any{"application/x-apple-aspen-config": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}},
			"303": map[string]any{"description": "Return to /enrol with a non-secret outcome: sign-in, closed, refused or unavailable."},
		},
	}
	addOpenAPIErrorSchemas(redeem, map[string]string{"400": "invalid-request"})
	paths[redeemMDMEnrolmentLinkPath] = map[string]any{"post": redeem}
}
