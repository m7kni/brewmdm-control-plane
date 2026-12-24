package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/appsession"

func addAppOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	limits := appsession.LimitsV1()
	version := map[string]any{"type": "integer", "const": 1}
	schemas["AppSessionRequest"] = closedOpenAPIObject([]string{"schemaVersion", "bootstrap"}, map[string]any{
		"schemaVersion": version,
		"bootstrap":     map[string]any{"type": "string", "maxLength": limits.BootstrapMaxBytes, "description": "Single-use value from the app's managed configuration"},
	})
	schemas["AppSession"] = closedOpenAPIObject([]string{"schemaVersion", "session"}, map[string]any{
		"schemaVersion": version,
		"session": closedOpenAPIObject([]string{"token", "expiresAt"}, map[string]any{
			"token":     map[string]any{"type": "string", "maxLength": limits.SessionTokenMaxBytes},
			"expiresAt": map[string]any{"type": "string", "format": "date-time"},
		}),
	})
	content := func(name string) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + name}}}
	}
	text := map[string]any{"type": "string"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	boolean := map[string]any{"type": "boolean"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	array := func(item string) map[string]any { return map[string]any{"type": "array", "items": ref(item)} }
	schemas["AppOrganisation"] = closedOpenAPIObject([]string{"name"}, map[string]any{
		"name": text, "supportText": text, "supportEmail": text, "supportPhone": text, "supportLink": text, "helpText": text, "privacyPolicyLink": text,
	})
	schemas["AppDevice"] = closedOpenAPIObject([]string{}, map[string]any{
		"name": text, "model": text, "osName": text, "osVersion": text, "supervised": boolean, "lastCheckInAt": timestamp,
		"enrolment": map[string]any{"type": "string", "enum": []string{"automated", "device", "account-driven-device", "account-driven-user"}},
	})
	schemas["AppRule"] = closedOpenAPIObject([]string{"id", "state", "reason"}, map[string]any{"id": text, "name": text, "state": text, "reason": text, "dueAt": timestamp})
	schemas["AppCompliance"] = closedOpenAPIObject([]string{"state", "evaluatedAt", "rules"}, map[string]any{"state": text, "evaluatedAt": timestamp, "rules": array("AppRule")})
	schemas["AppNotice"] = closedOpenAPIObject([]string{"id", "title", "body", "sentAt", "read"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "title": text, "body": text, "deadlineText": text, "sentAt": timestamp, "expiresAt": timestamp, "read": boolean,
	})
	schemas["AppOrganisationResponse"] = closedOpenAPIObject([]string{"schemaVersion", "organisation"}, map[string]any{"schemaVersion": version, "organisation": ref("AppOrganisation")})
	schemas["AppDeviceResponse"] = closedOpenAPIObject([]string{"schemaVersion", "device", "compliance"}, map[string]any{"schemaVersion": version, "device": ref("AppDevice"), "compliance": ref("AppCompliance")})
	schemas["AppNoticesResponse"] = closedOpenAPIObject([]string{"schemaVersion", "notices"}, map[string]any{"schemaVersion": version, "notices": array("AppNotice")})
	security, _ := openAPIComponents(document)
	security["AppSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	authenticated := func(description, response string, extra map[string]any) map[string]any {
		success := map[string]any{"description": "Success"}
		if response != "" {
			success["content"] = content(response)
		}
		responses := map[string]any{
			"200": success,
			"401": map[string]any{"description": "Session is not accepted"},
			"503": map[string]any{"description": "Unavailable"},
		}
		for code, value := range extra {
			responses[code] = value
		}
		return map[string]any{"description": description + " Device origin only.", "security": []map[string]any{{"AppSessionBearer": []any{}}}, "responses": responses}
	}
	paths[appOrganisationPath] = map[string]any{"get": authenticated("Management app: organisation and support contact.", "AppOrganisationResponse", nil)}
	paths[appDevicePath] = map[string]any{"get": authenticated("Management app: the session's device and compliance.", "AppDeviceResponse", nil)}
	paths[appNoticesPath] = map[string]any{"get": authenticated("Management app: notices sent to the session's device.", "AppNoticesResponse", nil)}
	read := authenticated("Management app: record a notice as read.", "", map[string]any{"404": map[string]any{"description": "Not a notice of this device"}})
	read["parameters"] = []map[string]any{{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}
	paths[appNoticeReadPath] = map[string]any{"post": read}
	paths[appSessionPath] = map[string]any{"post": map[string]any{
		"description": "Management app: exchange a bootstrap for a session. Device origin only.",
		"requestBody": map[string]any{"required": true, "content": content("AppSessionRequest")},
		"responses": map[string]any{
			"200": map[string]any{"description": "Session", "content": content("AppSession")},
			"401": map[string]any{"description": "Refused"},
			"429": map[string]any{"description": "Rate limited; the value is not spent"},
			"503": map[string]any{"description": "Unavailable; the value is not spent"},
		},
	}}
}
