package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/oidc"

func addUserEnrolmentOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["UserEnrolmentSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": oidc.EnrolmentSessionCookie}
	offer := closedOpenAPIObject([]string{"offered", "issued"}, map[string]any{"offered": map[string]any{"type": "boolean"}, "issued": map[string]any{"type": "boolean"}})
	text := map[string]any{"type": "string", "minLength": 1}
	organisation := closedOpenAPIObject([]string{}, map[string]any{
		"displayName": text, "helpDeskName": text, "supportEmail": text, "supportPhone": text, "supportLink": text,
	})
	organisation["description"] = "Saved organisation details. Unset fields are omitted; without an admitted enrolment session this object is empty."
	schemas["UserEnrolmentPage"] = closedOpenAPIObject([]string{"schemaVersion", "open", "organisation", "signedIn", "expiresAt", "profile", "agent", "agentVersion"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1},
		"open":          map[string]any{"type": "boolean", "description": "Whether an Owner or Admin has the enrolment page on"},
		"organisation":  organisation,
		"signedIn":      map[string]any{"type": "boolean"},
		"expiresAt":     map[string]any{"oneOf": []any{map[string]any{"type": "string", "format": "date-time"}, map[string]any{"type": "null"}}},
		"profile":       offer, "agent": offer,
		"profileEnrolled":            map[string]any{"const": true, "description": "Present only when the signed-in person's issued profile has a single current Mac device enrolment."},
		"profileExpired":             map[string]any{"const": true, "description": "Present only when the signed-in person's issued profile expired before a Mac obtained its identity. Never present with profileEnrolled."},
		"agentAdministratorDelivery": map[string]any{"const": true, "description": "Present only for a signed-in person when their administrator delivers agent enrolment."},
		"agentVersion":               map[string]any{"oneOf": []any{map[string]any{"type": "string", "minLength": 1}, map[string]any{"type": "null"}}},
	})
	operation := func(summary, description, success string, content map[string]any, codes map[string]string) map[string]any {
		response := map[string]any{"description": "Success", "headers": noStoreOpenAPIHeader()}
		if content != nil {
			response["content"] = content
		}
		result := map[string]any{"summary": summary, "description": description, "security": []any{}, "responses": map[string]any{success: response, "405": map[string]any{"description": "Method Not Allowed"}}}
		addOpenAPIErrorSchemas(result, codes)
		return result
	}
	download := func(mediaType string) map[string]any {
		return map[string]any{mediaType: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}
	}
	issueCodes := map[string]string{"400": "invalid-request", "401": "authentication-unavailable", "403": "forbidden", "404": "not-found", "409": "conflict", "503": "unavailable"}
	const session = "Authorised only by the enrolment page session of a person who signed in, which is not a console session. "
	securedDownload := func(summary, description, mediaType string, codes map[string]string) map[string]any {
		result := operation(summary, session+description, "200", download(mediaType), codes)
		result["security"] = []map[string]any{{"UserEnrolmentSessionCookie": []string{}}}
		return result
	}
	page := operation("Read the enrolment page", "Whether the page is open. Saved organisation contact, download offers and profile progress require a currently admitted enrolment session.", "200",
		map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/UserEnrolmentPage"}}}, map[string]string{"400": "invalid-request", "503": "unavailable"})
	page["parameters"] = browserReadHeaderParameters()
	paths["/api/v1/user-enrolment"] = map[string]any{"get": page}
	// The enrolment page checks the origin without using console CSRF.
	mutation := func(op map[string]any) map[string]any {
		op["parameters"] = append(browserReadHeaderParameters(), browserOriginParameter())
		return map[string]any{"post": op}
	}
	paths["/api/v1/user-enrolment/profile"] = mutation(securedDownload("Download the enrolment profile of a signed-in person", "One sign-in issues one profile; its enrolment belongs to that person.", "application/x-apple-aspen-config", issueCodes))
	paths["/api/v1/user-enrolment/agent-setup"] = mutation(securedDownload("Download the agent setup of a signed-in person", "Only offered if the persisted agent and console origins match. One sign-in issues one setup. Its one-use authorisation approves the agent of that person's Mac while their account is active and makes them its custodian.", "text/x-shellscript", issueCodes))
	agentPackage := securedDownload("Download the agent package", "Only offered if the persisted agent and console origins match.", "application/octet-stream", map[string]string{"400": "invalid-request", "401": "authentication-unavailable", "403": "forbidden", "404": "not-found", "503": "unavailable"})
	agentPackage["parameters"] = []map[string]any{browserSiteParameter()}
	paths["/api/v1/user-enrolment/agent-package"] = map[string]any{"get": agentPackage}
	paths["/api/v1/user-enrolment/sign-out"] = mutation(operation("Sign out of the enrolment page", session, "204", nil, map[string]string{"400": "invalid-request", "503": "unavailable"}))
	paths["/api/v1/user-enrolment/sign-in"] = map[string]any{"get": map[string]any{"summary": "Sign in on the enrolment page", "description": "Redirects to the bound identity provider with the enrolment callback on this origin.", "security": []any{}, "responses": map[string]any{
		"303": map[string]any{"description": "Browser redirect", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}, "Location": map[string]any{"schema": map[string]any{"type": "string"}}}},
		"400": map[string]any{"description": "Closed failure", "headers": noStoreOpenAPIHeader()}, "405": map[string]any{"description": "Method Not Allowed"}, "429": map[string]any{"description": "Closed failure", "headers": noStoreOpenAPIHeader()},
	}}}
	paths[oidc.EnrolmentCallbackPath] = map[string]any{"get": operation("Complete employee enrolment sign-in", "Browser return from the bound identity provider. Requires the portal attempt's state and browser correlation cookie. Returns to the enrolment page and never opens a console session.", "303", nil, map[string]string{"400": "invalid-request", "401": "authentication-unavailable"})}
}
