package httpapi

func backgroundLaunchdOpenAPI() map[string]any {
	text := map[string]any{"type": "string"}
	attribution := closedOpenAPIObject([]string{"configuration-identifier", "asset-identifier"}, map[string]any{"configuration-identifier": text, "asset-identifier": text})
	return closedOpenAPIObject([]string{"label", "program", "checksum"}, map[string]any{"label": text, "program": text, "checksum": text, "device-management": attribution})
}

func firewallSettingsOpenAPI() map[string]any {
	boolean := map[string]any{"type": "boolean"}
	text := map[string]any{"type": "string", "maxLength": 4096}
	application := closedOpenAPIObject([]string{}, map[string]any{"Allowed": boolean, "BundleID": text, "Name": text})
	return closedOpenAPIObject([]string{}, map[string]any{"FirewallEnabled": boolean, "BlockAllIncoming": boolean, "StealthMode": boolean, "Applications": map[string]any{"type": "array", "maxItems": 256, "items": application}, "LoggingEnabled": boolean, "LoggingOption": map[string]any{"type": "string", "enum": []string{"throttled", "brief", "detail"}}})
}

func addMDMSecurityBaselineOpenAPI(document map[string]any) {
	security, schemas := openAPIComponents(document)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	nullableReason := map[string]any{"type": []string{"string", "null"}}
	firewall := firewallSettingsOpenAPI()
	schemas["MDMFirewallInventoryV1"] = closedOpenAPIObject([]string{"schemaVersion", "state", "settings"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "state": map[string]any{"enum": []string{"reported", "invalid"}}, "settings": map[string]any{"anyOf": []any{firewall, map[string]any{"type": "null"}}}})
	schemas["MDMFirewallInventoryV1"].(map[string]any)["oneOf"] = []any{map[string]any{"properties": map[string]any{"state": map[string]any{"const": "reported"}, "settings": firewall}}, map[string]any{"properties": map[string]any{"state": map[string]any{"const": "invalid"}, "settings": map[string]any{"type": "null"}}}}
	registration := closedOpenAPIObject([]string{"identifier", "uid", "path", "state", "type", "observedAt", "reportId"}, map[string]any{"identifier": map[string]any{"type": "string", "minLength": 1}, "uid": map[string]any{"type": "integer", "minimum": -9007199254740991, "maximum": 9007199254740991}, "path": map[string]any{"type": "string"}, "state": map[string]any{"enum": []string{"not-registered", "enabled", "requires-approval", "not-found"}}, "type": map[string]any{"enum": []string{"daemon", "agent", "login-item", "app", "user-item"}}, "code-signature": map[string]any{"type": "string"}, "launchd": backgroundLaunchdOpenAPI(), "observedAt": map[string]any{"type": "string", "format": "date-time"}, "reportId": map[string]any{"type": "string", "format": "uuid"}})
	registration["dependentSchemas"] = map[string]any{"launchd": map[string]any{"properties": map[string]any{"type": map[string]any{"enum": []string{"daemon", "agent"}}}}}
	provenance := closedOpenAPIObject([]string{"path", "observedAt", "reportId"}, map[string]any{"path": map[string]any{"type": "string"}, "observedAt": map[string]any{"type": "string", "format": "date-time"}, "reportId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}})
	variants := []any{}
	complete := []any{}
	for _, control := range []string{"passcode", "disk-management", "background-tasks", "firewall", "gatekeeper", "system-extension", "managed-login-item", "notifications"} {
		properties := map[string]any{"control": map[string]any{"const": control}, "source": map[string]any{"const": "none"}, "availability": map[string]any{"const": "unavailable"}, "reason": map[string]any{"const": "unsupported-apple-resulting-state"}, "provenance": map[string]any{"type": "null"}, "value": map[string]any{"type": "null"}}
		var statesContract []any
		if control == "background-tasks" || control == "managed-login-item" || control == "firewall" {
			source := "ddm"
			registrationRecord := registration
			if control == "managed-login-item" {
				fields := map[string]any{}
				for name, field := range registration["properties"].(map[string]any) {
					fields[name] = field
				}
				fields["type"] = map[string]any{"const": "login-item"}
				registrationRecord = closedOpenAPIObject(registration["required"].([]string), fields)
				registrationRecord["not"] = map[string]any{"required": []string{"launchd"}}
			}
			value := closedOpenAPIObject([]string{"registrations"}, map[string]any{"registrations": map[string]any{"type": "array", "maxItems": 4096, "items": registrationRecord}})
			if control == "firewall" {
				source = "inventory"
				value = closedOpenAPIObject([]string{"firewall"}, map[string]any{"firewall": firewall})
			}
			properties["source"] = map[string]any{"const": source}
			states := []string{"reported", "invalid", "unreported"}
			if source == "ddm" {
				states = append(states, "partial")
			}
			properties["availability"] = map[string]any{"enum": states}
			properties["reason"] = nullableReason
			properties["provenance"] = map[string]any{"anyOf": []any{provenance, map[string]any{"type": "null"}}}
			properties["value"] = map[string]any{"anyOf": []any{value, map[string]any{"type": "null"}}}
			path := "services.background-task"
			reportID := map[string]any{"type": "string", "format": "uuid"}
			if source == "inventory" {
				path = "SecurityInfo/SecurityInfo/FirewallSettings"
				reportID = map[string]any{"type": "null"}
			}
			observedProvenance := closedOpenAPIObject([]string{"path", "observedAt", "reportId"}, map[string]any{"path": map[string]any{"const": path}, "observedAt": map[string]any{"type": "string", "format": "date-time"}, "reportId": reportID})
			branch := func(state string, reason any, proof any, observation any) any {
				return map[string]any{"properties": map[string]any{"availability": map[string]any{"const": state}, "reason": map[string]any{"const": reason}, "provenance": proof, "value": observation}}
			}
			null := map[string]any{"type": "null"}
			statesContract = []any{branch("unreported", "no-resulting-observation", null, null), branch("reported", nil, observedProvenance, value)}
			invalidValue := any(value)
			if source == "inventory" {
				invalidValue = null
			} else {
				statesContract = append(statesContract, branch("partial", "incomplete-registration-observation", observedProvenance, value))
			}
			statesContract = append(statesContract, branch("invalid", "invalid-resulting-observation", observedProvenance, invalidValue))
		}
		variant := closedOpenAPIObject([]string{"control", "source", "availability", "reason", "provenance", "value"}, properties)
		if statesContract != nil {
			variant["oneOf"] = statesContract
		}
		variants = append(variants, variant)
		complete = append(complete, map[string]any{"contains": map[string]any{"type": "object", "required": []string{"control"}, "properties": map[string]any{"control": map[string]any{"const": control}}}, "minContains": 1, "maxContains": 1})
	}
	baseline := closedOpenAPIObject([]string{"schemaVersion", "controls"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "controls": map[string]any{"type": "array", "minItems": 8, "maxItems": 8, "items": map[string]any{"oneOf": variants}, "allOf": complete}})
	channel := closedOpenAPIObject([]string{"enrolmentId", "channel", "baseline"}, map[string]any{"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "channel": map[string]any{"enum": []string{"device", "user"}}, "baseline": baseline})
	schemas["MDMSecurityBaselineRead"] = closedOpenAPIObject([]string{"deviceId", "status", "channels"}, map[string]any{"deviceId": map[string]any{"type": "string", "format": "uuid"}, "status": map[string]any{"enum": []string{"observed", "unavailable"}}, "channels": map[string]any{"type": "array", "items": channel}})
	document["paths"].(map[string]any)["/api/v1/devices/{deviceId}/mdm/security-baseline"] = map[string]any{"get": map[string]any{"summary": "Read native security-baseline resulting observations", "description": "Existing authenticated FleetRead device-read snapshot and byte refusal apply. Eight Mac controls are represented independently. Unsupported Apple resulting state is unavailable with null value/provenance, never declaration/profile acceptance. Background-task and managed-login-item values mean registration only, not running, successful execution or policy enforcement. Firewall settings are authenticated SecurityInfo inventory; missing fields are unknown and observed false is retained. Inventory timestamps are server receipt times and have no DDM reportId. Retained element provenance remains independent of list update time. No query is auto-enqueued and no posture/freshness/compliance verdict is invented.", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": []map[string]any{{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}, "responses": map[string]any{"200": map[string]any{"description": "Versioned native-observation readback; not a compliance verdict", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMSecurityBaselineRead"}}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Device not found"}, "503": map[string]any{"description": "Read unavailable or byte budget exceeded"}}}}
}
