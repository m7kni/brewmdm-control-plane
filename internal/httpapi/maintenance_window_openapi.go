package httpapi

func addMaintenanceWindowOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	windowKind := map[string]any{"type": "string", "enum": []string{"one-off", "weekly"}}
	timeBasis := map[string]any{"type": "string", "enum": []string{"fixed", "device-local"}}

	schemas["MaintenanceWindowScopeV1"] = closedOpenAPIObject([]string{"fleetWide", "groupIds"}, map[string]any{
		"fleetWide": map[string]any{"type": "boolean"},
		"groupIds":  map[string]any{"type": "array", "items": uuid, "uniqueItems": true},
	})
	schemas["MaintenanceWindowV1"] = closedOpenAPIObject([]string{
		"id", "name", "kind", "timeBasis", "fixedTimezone", "fixedStart", "fixedEnd", "localStart", "localEnd", "weekdays", "startMinute", "endMinute", "scope", "enabled", "createdAt", "updatedAt",
	}, map[string]any{
		"id": uuid, "name": map[string]any{"type": "string", "minLength": 1, "maxLength": 120}, "kind": windowKind, "timeBasis": timeBasis,
		"fixedTimezone": map[string]any{"type": "string"}, "fixedStart": dateTime, "fixedEnd": dateTime,
		"localStart": dateTime, "localEnd": dateTime, "weekdays": map[string]any{"type": "integer", "minimum": 0, "maximum": 127},
		"startMinute": map[string]any{"type": "integer", "minimum": 0, "maximum": 1439}, "endMinute": map[string]any{"type": "integer", "minimum": 0, "maximum": 1439},
		"scope": ref("MaintenanceWindowScopeV1"), "enabled": map[string]any{"type": "boolean"}, "createdAt": dateTime, "updatedAt": dateTime,
	})
	create := closedOpenAPIObject([]string{"name", "kind", "timeBasis", "scope"}, map[string]any{
		"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 120}, "kind": windowKind, "timeBasis": timeBasis,
		"fixedTimezone": map[string]any{"type": "string"}, "fixedStart": dateTime, "fixedEnd": dateTime, "localStart": dateTime, "localEnd": dateTime,
		"weekdays": map[string]any{"type": "integer", "minimum": 0, "maximum": 127}, "startMinute": map[string]any{"type": "integer", "minimum": 0, "maximum": 1439}, "endMinute": map[string]any{"type": "integer", "minimum": 0, "maximum": 1439},
		"scope": ref("MaintenanceWindowScopeV1"),
	})
	enabled := closedOpenAPIObject([]string{"enabled"}, map[string]any{"enabled": map[string]any{"type": "boolean"}})
	override := closedOpenAPIObject([]string{"confirmation", "reason"}, map[string]any{"confirmation": map[string]any{"const": "OVERRIDE MAINTENANCE WINDOW"}, "reason": map[string]any{"type": "string", "minLength": 1, "maxLength": 500}})
	scope := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	csrf := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	list := waveSixBrowserOperation("List named maintenance windows", nil, closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("MaintenanceWindowV1")}}), "200")
	list["security"] = scope
	list["parameters"] = csrf
	addOpenAPIErrorSchemas(list, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	paths["/api/v1/maintenance-windows"] = map[string]any{"get": list, "post": func() map[string]any {
		operation := waveSixBrowserOperation("Create a named maintenance window", create, closedOpenAPIObject([]string{"window"}, map[string]any{"window": ref("MaintenanceWindowV1")}), "201")
		operation["security"] = scope
		operation["parameters"] = csrf
		addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
		return operation
	}()}
	windowID := map[string]any{"name": "windowId", "in": "path", "required": true, "schema": uuid}
	withCSRF := func(parameters ...map[string]any) []map[string]any {
		result := make([]map[string]any, 0, len(csrf)+len(parameters))
		result = append(result, csrf...)
		result = append(result, parameters...)
		return result
	}
	update := waveSixBrowserOperation("Enable or disable a maintenance window", enabled, closedOpenAPIObject([]string{"window"}, map[string]any{"window": ref("MaintenanceWindowV1")}), "200")
	update["security"] = scope
	update["parameters"] = withCSRF(windowID)
	addOpenAPIErrorSchemas(update, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})
	remove := waveSixBrowserOperation("Delete a maintenance window", nil, nil, "204")
	remove["security"] = scope
	remove["parameters"] = withCSRF(windowID)
	addOpenAPIErrorSchemas(remove, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
	paths["/api/v1/maintenance-windows/{windowId}"] = map[string]any{"put": update, "delete": remove}
	scheduleID := map[string]any{"name": "scheduleId", "in": "path", "required": true, "schema": uuid}
	emergency := waveSixBrowserOperation("Override a maintenance window for one pending schedule", override, nil, "204")
	emergency["security"] = scope
	emergency["parameters"] = withCSRF(scheduleID)
	addOpenAPIErrorSchemas(emergency, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
	paths["/api/v1/operation-schedules/{scheduleId}/maintenance-override"] = map[string]any{"post": emergency}
	addBrowserSessionPaths(document, paths)
}
