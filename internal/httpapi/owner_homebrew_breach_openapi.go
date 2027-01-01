package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/obs"

func addHomebrewBreachOpenAPI(_ map[string]any, paths map[string]any) {
	text := map[string]any{"type": "string"}
	id := map[string]any{"type": "string", "format": "uuid"}
	time := map[string]any{"type": "string", "format": "date-time"}
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	list := func(items map[string]any) map[string]any { return map[string]any{"type": "array", "items": items} }
	changes := closedOpenAPIObject([]string{"kind", "identity", "changeKind", "admission", "presence"}, map[string]any{
		"kind": enum("formula", "cask"), "identity": text, "changeKind": enum("added", "changed", "removed"),
		"admission": enum("admitted", "denied"), "presence": enum("unknown", "installed", "not-installed"),
	})
	groups := closedOpenAPIObject([]string{"groupId", "groupName", "change"}, map[string]any{
		"groupId": id, "groupName": text, "change": enum("join", "leave", "unavailable"),
	})
	review := closedOpenAPIObject([]string{"executionId", "outcome", "acceptedAt", "operation", "targetKind", "targetIdentity", "inventoryCollectedAt", "changes", "statusAfterClearance", "smartGroupChanges"}, map[string]any{
		"executionId": id, "outcome": enum("containment-breach", "containment-unknown"), "acceptedAt": time,
		"operation": enum("install", "upgrade", "uninstall"), "targetKind": enum("formula", "cask"), "targetIdentity": text,
		"inventoryCollectedAt": map[string]any{"oneOf": []map[string]any{time, {"type": "null"}}},
		"changes":              list(changes), "statusAfterClearance": enum("compliant", "not-evaluated"), "smartGroupChanges": list(groups),
	})
	request := closedOpenAPIObject([]string{"executionId", "reason"}, map[string]any{
		"executionId": id, "reason": map[string]any{"type": "string", "minLength": 1, "description": "A plain-text reason bounded by the Homebrew clearance reason UTF-8 byte limit."},
	})
	receipt := closedOpenAPIObject([]string{"executionId"}, map[string]any{"executionId": id})

	read := waveSixBrowserOperation("Review the current Homebrew breach and preview the clearance for this device. A smart group change of unavailable means that directory data prevents a membership prediction for that group. Requires an Owner or Admin.", nil, review, "200")
	write := waveSixBrowserOperation("Record why the reviewed Homebrew breach was cleared. Requires an Owner or Admin. A different current breach returns 409.", request, receipt, "200")
	headers := []map[string]any{
		{"name": "deviceId", "in": "path", "required": true, "schema": id},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	read["parameters"] = headers
	write["parameters"] = append(append([]map[string]any{}, headers...), map[string]any{"name": "Origin", "in": "header", "required": true, "schema": text})
	for _, op := range []map[string]any{read, write} {
		op["responses"].(map[string]any)["404"] = map[string]any{"description": "Breach or device unavailable"}
	}
	errors := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"}
	errors["409"] = "invalid-state"
	addOpenAPIErrorSchemas(read, errors)
	addOpenAPIErrorSchemas(write, errors)
	paths[string(obs.RouteOwnerHomebrewBreach)] = map[string]any{"get": read}
	paths[string(obs.RouteOwnerHomebrewBreachClearance)] = map[string]any{"post": write}
}
