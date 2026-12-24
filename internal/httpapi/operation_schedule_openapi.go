package httpapi

func addOperationScheduleOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	nullableUUID := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	nullableDateTime := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	caskUpgradePolicy := map[string]any{"type": "string", "enum": []string{"skip-self-updating", "include-self-updating"}}
	command := map[string]any{"type": "string", "enum": []string{"homebrew-install", "homebrew-upgrade", "homebrew-uninstall"}}
	state := map[string]any{"type": "string", "enum": []string{"pending", "materialized", "failed", "cancelled", "expired"}}
	reason := map[string]any{"type": []string{"string", "null"}, "enum": []any{nil, "creator-authority-unavailable", "materialization-conflict", "cancelled", "window-expired"}}
	deferralReason := map[string]any{"type": []string{"string", "null"}, "enum": []any{nil, "window-blocked", "device-timezone-unavailable"}}

	schemas["OperationScheduleGroupV1"] = closedOpenAPIObject([]string{"groupId", "revision", "name", "membershipDigest"}, map[string]any{
		"groupId": uuid, "revision": map[string]any{"type": "integer", "minimum": 1}, "name": map[string]any{"type": "string"}, "membershipDigest": map[string]any{"type": "string"}, "skippedTargets": skippedTargetsSchema(),
	})
	responseVariants := func(required []string, commonProperties map[string]any) map[string]any {
		variant := func(operationSchema, packageKindSchema map[string]any, withPolicy bool) map[string]any {
			properties := cloneOpenAPIProperties(commonProperties)
			properties["operation"] = operationSchema
			properties["packageKind"] = packageKindSchema
			variantRequired := append([]string(nil), required...)
			if withPolicy {
				properties["caskUpgradePolicy"] = caskUpgradePolicy
				variantRequired = append(variantRequired, "caskUpgradePolicy")
			}
			return closedOpenAPIObject(variantRequired, properties)
		}
		return map[string]any{"oneOf": []any{
			variant(map[string]any{"type": "string", "enum": []string{"install", "upgrade", "uninstall"}}, map[string]any{"const": "formula"}, false),
			variant(map[string]any{"const": "uninstall"}, map[string]any{"const": "cask"}, false),
			variant(map[string]any{"const": "upgrade"}, map[string]any{"const": "cask"}, true),
		}}
	}
	summaryProperties := map[string]any{
		"id": uuid, "creatorUserId": uuid, "packageIdentity": map[string]any{"type": "string"},
		"targetCount": map[string]any{"type": "integer", "minimum": 0}, "group": ref("OperationScheduleGroupV1"),
		"notBefore": dateTime, "notAfter": dateTime, "state": state, "operationId": nullableUUID, "campaignId": nullableUUID, "terminalReason": reason,
		"createdAt": dateTime, "terminalAt": nullableDateTime, "deferredByWindowId": nullableUUID, "deferredByWindowName": nullableString, "deferredUntil": nullableDateTime, "deferralReason": deferralReason,
	}
	summaryRequired := []string{"id", "creatorUserId", "operation", "packageKind", "packageIdentity", "targetCount", "notBefore", "notAfter", "state", "operationId", "campaignId", "terminalReason", "createdAt", "terminalAt"}
	schemas["OperationScheduleSummaryV1"] = responseVariants(summaryRequired, summaryProperties)
	detailProperties := map[string]any{
		"id": uuid, "creatorUserId": uuid, "packageIdentity": map[string]any{"type": "string"},
		"endpointIds": map[string]any{"type": "array", "minItems": 0, "uniqueItems": true, "items": uuid}, "group": ref("OperationScheduleGroupV1"),
		"notBefore": dateTime, "notAfter": dateTime, "state": state, "operationId": nullableUUID, "campaignId": nullableUUID, "terminalReason": reason,
		"createdAt": dateTime, "terminalAt": nullableDateTime, "deferredByWindowId": nullableUUID, "deferredByWindowName": nullableString, "deferredUntil": nullableDateTime, "deferralReason": deferralReason, "replayed": map[string]any{"type": "boolean"},
	}
	detailRequired := []string{"id", "creatorUserId", "operation", "packageKind", "packageIdentity", "endpointIds", "notBefore", "notAfter", "state", "operationId", "campaignId", "terminalReason", "createdAt", "terminalAt", "replayed"}
	schemas["OperationScheduleV1"] = responseVariants(detailRequired, detailProperties)
	schemas["OperationSchedulePageV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("OperationScheduleSummaryV1")}, "nextCursor": nullableString,
	})
	schemas["OperationScheduleEnvelopeV1"] = closedOpenAPIObject([]string{"schedule"}, map[string]any{"schedule": ref("OperationScheduleV1")})

	formulaReference := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{"kind": map[string]any{"const": "formula"}, "identity": map[string]any{"type": "string"}})
	caskReference := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{"kind": map[string]any{"const": "cask"}, "identity": map[string]any{"type": "string"}})
	commandInput := map[string]any{"oneOf": []any{
		closedOpenAPIObject([]string{"kind", "target"}, map[string]any{"kind": command, "target": formulaReference}),
		closedOpenAPIObject([]string{"kind", "target"}, map[string]any{"kind": map[string]any{"const": "homebrew-uninstall"}, "target": caskReference}),
		closedOpenAPIObject([]string{"kind", "target", "caskUpgradePolicy"}, map[string]any{"kind": map[string]any{"const": "homebrew-upgrade"}, "target": caskReference, "caskUpgradePolicy": caskUpgradePolicy}),
	}}
	commonCreate := map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "operation": commandInput, "notBefore": dateTime, "notAfter": dateTime,
	}
	endpointCreateProperties := cloneOpenAPIProperties(commonCreate)
	endpointCreateProperties["targetEndpointIds"] = map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "items": uuid}
	groupCreateProperties := cloneOpenAPIProperties(commonCreate)
	groupCreateProperties["targetGroup"] = closedOpenAPIObject([]string{"groupId", "revision"}, map[string]any{"groupId": uuid, "revision": map[string]any{"type": "integer", "minimum": 1}})
	schemas["OperationScheduleCreateWithEndpointIdsV1"] = closedOpenAPIObject([]string{"schemaVersion", "operation", "targetEndpointIds", "notBefore", "notAfter"}, endpointCreateProperties)
	schemas["OperationScheduleCreateWithGroupV1"] = closedOpenAPIObject([]string{"schemaVersion", "operation", "targetGroup", "notBefore", "notAfter"}, groupCreateProperties)
	schemas["OperationScheduleCreateV1"] = map[string]any{"oneOf": []any{ref("OperationScheduleCreateWithEndpointIdsV1"), ref("OperationScheduleCreateWithGroupV1")}}
	schemas["OperationScheduleCancelV1"] = closedOpenAPIObject([]string{}, map[string]any{})

	query := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": false, "schema": schema}
	}
	list := waveSixBrowserOperation("List one-off UTC operation schedules", nil, ref("OperationSchedulePageV1"), "200")
	list["parameters"] = []map[string]any{
		query("search", map[string]any{"type": "string"}), query("state", state),
		query("sort", map[string]any{"type": "string", "enum": []string{"notBefore", "createdAt", "packageIdentity", "state"}}),
		query("direction", map[string]any{"type": "string", "enum": []string{"asc", "desc"}}), query("cursor", map[string]any{"type": "string"}),
	}
	delete(list["responses"].(map[string]any), "409")
	addOpenAPIErrorSchemas(list, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	create := waveSixBrowserOperation("Create a one-off UTC operation schedule", ref("OperationScheduleCreateV1"), ref("OperationScheduleEnvelopeV1"), "201")
	create["description"] = installTapAuthorityDescription + " The schedule checks this again when it runs."
	create["parameters"] = []map[string]any{{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	addOpenAPIErrorSchemas(create, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
	paths["/api/v1/operation-schedules"] = map[string]any{"get": list, "post": create}

	scheduleID := map[string]any{"name": "scheduleId", "in": "path", "required": true, "schema": uuid}
	read := waveSixBrowserOperation("Read one exact operation schedule", nil, ref("OperationScheduleEnvelopeV1"), "200")
	read["parameters"] = []map[string]any{scheduleID}
	addOperationScheduleNotFound(read)
	paths["/api/v1/operation-schedules/{scheduleId}"] = map[string]any{"get": read}

	cancel := waveSixBrowserOperation("Cancel one pending operation schedule", ref("OperationScheduleCancelV1"), ref("OperationScheduleEnvelopeV1"), "200")
	cancel["parameters"] = []map[string]any{scheduleID, {"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	addOperationScheduleNotFound(cancel)
	paths["/api/v1/operation-schedules/{scheduleId}/cancel"] = map[string]any{"post": cancel}
	addBrowserSessionPaths(document, paths)
}

func cloneOpenAPIProperties(source map[string]any) map[string]any {
	result := make(map[string]any, len(source)+1)
	for key, value := range source {
		result[key] = value
	}
	return result
}

func addOperationScheduleNotFound(operation map[string]any) {
	operation["responses"].(map[string]any)["404"] = map[string]any{"description": "Not found"}
	if operation["requestBody"] == nil {
		delete(operation["responses"].(map[string]any), "409")
	}
	codes := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"}
	if operation["responses"].(map[string]any)["409"] != nil {
		codes["409"] = "invalid-state"
	}
	addOpenAPIErrorSchemas(operation, codes)
}
