package httpapi

func addAppsCatalogueRemovalOpenAPI(document map[string]any) {
	_, schemas := openAPIComponents(document)
	id := map[string]any{"type": "string", "format": "uuid"}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	confirmation := map[string]any{"type": "string", "pattern": removalConfirmationPattern}
	schemas["ManagedAppRemovalRequest"] = closedOpenAPIObject([]string{"bundleIdentifier", "targetKind", "targetId"}, map[string]any{
		"bundleIdentifier": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`},
		"targetKind":       map[string]any{"type": "string", "enum": []string{"enrolment", "group"}},
		"targetId":         id,
		"confirmation":     confirmation,
	})
	schemas["ManagedAppRemovalPreview"] = closedOpenAPIObject([]string{"confirmation", "enrolmentIds"}, map[string]any{
		"confirmation": confirmation,
		"enrolmentIds": map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "items": id},
	})
	schemas["ManagedAppRemovalReceipt"] = managedAppRemovalReceiptOpenAPI(id)
	post := map[string]any{
		"summary":     "Review or request removal of a managed app from one device or group",
		"description": "Requires device.destructive. Omit confirmation to review the current device enrolments without queuing anything. Supply the returned confirmation for the same app and target, with fresh browser authority or an admitted Owner or Admin agent grant, to queue management checks. A 409 reports a changed selection, blocking intent or no eligible targets. Does not withdraw intent, reclaim a licence or run package removal. No query or Idempotency-Key.",
		"security":    security,
		"requestBody": map[string]any{"required": true, "content": removalOpenAPIContent(map[string]any{"$ref": "#/components/schemas/ManagedAppRemovalRequest"})},
		"responses": map[string]any{
			"200": map[string]any{"description": "Target preview, no commands queued", "content": removalOpenAPIContent(map[string]any{"$ref": "#/components/schemas/ManagedAppRemovalPreview"})},
			"202": map[string]any{"description": "Queued management checks", "content": removalOpenAPIContent(map[string]any{"$ref": "#/components/schemas/ManagedAppRemovalReceipt"})},
		},
	}
	addOpenAPIErrorSchemas(post, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
	get := map[string]any{
		"summary":     "Read device outcomes for a managed app removal request",
		"description": "Requires FleetRead. Acknowledged is a device command result, not a later observation of what is installed.",
		"security":    security,
		"parameters":  []map[string]any{{"name": "removalId", "in": "path", "required": true, "schema": id}},
		"responses": map[string]any{"200": map[string]any{"description": "Check and command outcomes", "content": removalOpenAPIContent(map[string]any{
			"type": "array", "items": closedOpenAPIObject([]string{"enrolmentId", "state", "blocker"}, map[string]any{
				"blocker":     map[string]any{"type": []string{"string", "null"}},
				"enrolmentId": id, "state": map[string]any{"type": "string", "enum": []string{"checking", "requester-ended", "check-incomplete", "not-confirmed-managed", "target-changed", "blocked", "removal-pending", "acknowledged", "failed", "parked", "cancelled"}},
			}),
		})}},
	}
	addOpenAPIErrorSchemas(get, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})
	paths := make(map[string]any)
	paths[appsCatalogueRemovalsPath] = map[string]any{"post": post}
	paths[appsCatalogueRemovalReadPath] = map[string]any{"get": get}
	addBrowserSessionPaths(document, paths)
}

func managedAppRemovalReceiptOpenAPI(id map[string]any) map[string]any {
	count := map[string]any{"type": "integer", "minimum": 0}
	return closedOpenAPIObject([]string{"requestId", "checksQueued", "skipped"}, map[string]any{
		"requestId": id, "checksQueued": count, "skipped": count,
	})
}

func removalOpenAPIContent(schema map[string]any) map[string]any {
	return map[string]any{"application/json": map[string]any{"schema": schema}}
}
