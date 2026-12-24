package httpapi

import (
	"github.com/m7kni/brewmdm-protocol/go/catalogue"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

func addCompanionNoticeOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	text := func(maximum int) map[string]any { return map[string]any{"type": "string", "maxLength": maximum} }
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	nullable := func(value map[string]any) map[string]any {
		return map[string]any{"oneOf": []map[string]any{value, {"type": "null"}}}
	}
	array := func(item map[string]any, maximum int) map[string]any {
		return map[string]any{"type": "array", "items": item, "maxItems": maximum}
	}
	uuid := map[string]any{"type": "string", "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	boolean := map[string]any{"type": "boolean"}
	version := map[string]any{"type": "integer", "const": wire.CompanionNoticesV1FormatVersion}
	title, body, deadline := text(wire.CompanionNoticesV1TitleMaximumCharacters), text(wire.CompanionNoticesV1BodyMaximumCharacters), text(wire.CompanionNoticesV1DeadlineTextMaximumCharacters)
	localUser := closedOpenAPIObject([]string{"kind", "uid", "auditSessionId"}, map[string]any{
		"kind":           map[string]any{"const": "local-macos-user"},
		"uid":            map[string]any{"type": "integer", "minimum": catalogue.CatalogueV1LocalUserUIDMinimum, "maximum": catalogue.CatalogueV1LocalUserUIDMaximum},
		"auditSessionId": map[string]any{"type": "integer", "minimum": catalogue.CatalogueV1LocalUserAuditSessionIDMinimum, "maximum": catalogue.CatalogueV1LocalUserAuditSessionIDMaximum},
	})
	message := closedOpenAPIObject([]string{"id", "title", "body", "deadlineText", "sentAt", "expiresAt", "displayed", "acknowledged"}, map[string]any{
		"id": uuid, "title": title, "body": body, "deadlineText": nullable(deadline), "sentAt": timestamp, "expiresAt": timestamp, "displayed": boolean, "acknowledged": boolean,
	})
	update := closedOpenAPIObject([]string{"targetOsVersion", "targetBuildVersion", "deadlineLocal"}, map[string]any{
		"targetOsVersion": map[string]any{"type": "string"}, "targetBuildVersion": nullable(map[string]any{"type": "string"}),
		"deadlineLocal": map[string]any{"type": "string", "description": "Device-local deadline, without an offset"},
	})
	operation := closedOpenAPIObject([]string{"id", "action", "packageKind", "packageIdentity", "state", "notBefore", "expiresAt"}, map[string]any{
		"id": uuid, "action": enum("install", "upgrade", "uninstall"), "packageKind": enum("formula", "cask"), "packageIdentity": map[string]any{"type": "string"},
		"state": enum("scheduled", "queued", "running"), "notBefore": nullable(timestamp), "expiresAt": timestamp,
	})
	pending := closedOpenAPIObject([]string{"osUpdateState", "osUpdates", "operations", "operationsTruncated"}, map[string]any{
		"osUpdateState": enum("known", "unknown", "not-enrolled"), "osUpdates": array(update, wire.CompanionNoticesV1DeviceChanges),
		"operations": array(operation, wire.CompanionNoticesV1DeviceChanges), "operationsTruncated": boolean,
	})
	deviceReceipt := closedOpenAPIObject([]string{"localUid", "displayedAt", "acknowledgedAt"}, map[string]any{
		"localUid":       map[string]any{"type": "integer", "minimum": catalogue.CatalogueV1LocalUserUIDMinimum, "maximum": catalogue.CatalogueV1LocalUserUIDMaximum},
		"displayedAt":    timestamp,
		"acknowledgedAt": nullable(timestamp),
	})
	deviceRecord := closedOpenAPIObject([]string{"id", "title", "body", "deadlineText", "sentAt", "expiresAt", "withdrawnAt", "deliveredAt", "recipients", "excludedMembers", "receipts"}, map[string]any{
		"readAt": timestamp,
		"id":     uuid, "title": title, "body": body, "deadlineText": nullable(deadline),
		"sentAt": timestamp, "expiresAt": timestamp, "withdrawnAt": nullable(timestamp), "deliveredAt": nullable(timestamp),
		"recipients":      map[string]any{"type": "integer", "minimum": 1, "maximum": wire.CompanionNoticesV1MaximumRecipients},
		"excludedMembers": map[string]any{"type": "integer", "minimum": 0},
		"receipts":        array(deviceReceipt, wire.CompanionNoticesV1LocalUsersPerDevice),
	})
	schemas["CompanionNoticesQueryRequestV1"] = closedOpenAPIObject([]string{"schemaVersion", "localUser"}, map[string]any{"schemaVersion": version, "localUser": localUser})
	schemas["CompanionNoticesQueryResponseV1"] = closedOpenAPIObject([]string{"schemaVersion", "messages", "messagesTruncated", "pendingChanges"}, map[string]any{
		"schemaVersion": version, "messages": array(message, wire.CompanionNoticesV1DeviceMessages), "messagesTruncated": boolean, "pendingChanges": pending,
	})
	schemas["CompanionNoticesReceiptRequestV1"] = closedOpenAPIObject([]string{"schemaVersion", "messageId", "event", "localUser"}, map[string]any{
		"schemaVersion": version, "messageId": uuid, "event": enum("displayed", "acknowledged"), "localUser": localUser,
	})
	schemas["CompanionNoticesReceiptResponseV1"] = closedOpenAPIObject([]string{"schemaVersion", "receipt"}, map[string]any{
		"schemaVersion": version, "receipt": closedOpenAPIObject([]string{"messageId", "displayedAt", "acknowledgedAt"}, map[string]any{"messageId": uuid, "displayedAt": timestamp, "acknowledgedAt": nullable(timestamp)}),
	})
	schemas["DeviceMessageListResponse"] = closedOpenAPIObject([]string{"items"}, map[string]any{
		"items": array(deviceRecord, wire.CompanionNoticesV1DeviceMessages),
	})
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	post := func(summary string, auth []map[string]any, request, response map[string]any, status, description string, errors map[string]string) map[string]any {
		op := map[string]any{
			"summary": summary, "security": auth,
			"requestBody": map[string]any{"required": true, "content": content(request)},
			"responses":   map[string]any{status: map[string]any{"description": description, "content": content(response)}},
		}
		addOpenAPIErrorSchemas(op, errors)
		return op
	}
	device := []map[string]any{{"DeviceSessionBearer": []string{}}}
	paths[agentNoticesQueryPath] = map[string]any{"post": post("Read literal notices and pending changes from the bound agent origin", device,
		ref("CompanionNoticesQueryRequestV1"), ref("CompanionNoticesQueryResponseV1"), "200", "Device notices", map[string]string{"400": "invalid-request", "401": "unauthorized", "503": "unavailable"})}
	paths[agentNoticesReceiptsPath] = map[string]any{"post": post("Report display or acknowledgement to the bound agent origin", device,
		ref("CompanionNoticesReceiptRequestV1"), ref("CompanionNoticesReceiptResponseV1"), "200", "Recorded receipt", map[string]string{"400": "invalid-request", "401": "unauthorized", "404": "not-found", "409": "invalid-state", "503": "unavailable"})}
	process := map[string]any{"oneOf": []map[string]any{
		closedOpenAPIObject([]string{"result", "observedAt", "runningState"}, map[string]any{
			"result": map[string]any{"const": wire.PendingNativeUpdatesResultV1Observed}, "observedAt": timestamp,
			"runningState": enum(string(wire.PendingNativeUpdatesRunningStateV1Running), string(wire.PendingNativeUpdatesRunningStateV1NotRunning)),
		}),
		closedOpenAPIObject([]string{"result", "observedAt"}, map[string]any{
			"result": map[string]any{"const": wire.PendingNativeUpdatesResultV1Stale}, "observedAt": timestamp,
		}),
		closedOpenAPIObject([]string{"result"}, map[string]any{"result": map[string]any{"const": wire.PendingNativeUpdatesResultV1Unknown}}),
	}}
	catalogueText := map[string]any{"type": "string", "minLength": 1, "maxLength": catalogue.CatalogueV1ManagedTextUTF8BytesMaximum,
		"description": "Literal text within the native catalogue UTF-8 byte limit"}
	nativeUpdate := closedOpenAPIObject([]string{"itemId", "title", "targetVersion", "deadlineAt", "process"}, map[string]any{
		"itemId": uuid, "title": catalogueText, "targetVersion": catalogueText, "deadlineAt": timestamp, "process": process,
	})
	schemas["PendingNativeUpdatesResponseV1"] = closedOpenAPIObject([]string{"schemaId", "state", "updates"}, map[string]any{
		"schemaId": map[string]any{"const": wire.PendingNativeUpdatesSchemaIDV1},
		"state":    enum(string(wire.PendingNativeUpdatesStateV1Known), string(wire.PendingNativeUpdatesStateV1Incomplete)),
		"updates":  array(nativeUpdate, wire.CompanionNoticesV1DeviceChanges),
	})
	native := map[string]any{
		"summary":  "Read live pending native updates before first send from the bound agent origin",
		"security": device,
		"responses": map[string]any{"200": map[string]any{"description": "Read-only pending native updates and last process observation",
			"content": content(ref("PendingNativeUpdatesResponseV1"))}},
	}
	addOpenAPIErrorSchemas(native, map[string]string{"400": "invalid-request", "401": "unauthorized", "503": "unavailable"})
	paths[agentPendingNativeUpdatesPath] = map[string]any{"get": native}
	browser := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	send := post("Queue a literal notice for a Mac or group", browser,
		closedOpenAPIObject([]string{"title", "body"}, map[string]any{"title": title, "body": body, "deadlineText": deadline}),
		closedOpenAPIObject([]string{"id", "sentAt", "recipients", "excludedMembers"}, map[string]any{
			"id": uuid, "sentAt": timestamp, "recipients": map[string]any{"type": "integer", "maximum": wire.CompanionNoticesV1MaximumRecipients}, "excludedMembers": map[string]any{"type": "integer"},
		}), "201", "Queued, not yet displayed or acknowledged", map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "429": "rate-limited", "503": "unavailable"})
	send["parameters"] = []map[string]any{
		{"name": "targetKind", "in": "path", "required": true, "schema": enum("device", "group")},
		{"name": "targetId", "in": "path", "required": true, "schema": uuid},
		{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the CSRF cookie"},
		{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	paths[noticeSendPath] = map[string]any{"post": send}

	list := map[string]any{
		"summary":  "List companion notices and recorded display or acknowledgement receipts for a device",
		"security": browser,
		"parameters": []map[string]any{
			{"name": "deviceId", "in": "path", "required": true, "schema": uuid},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the CSRF cookie"},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"responses": map[string]any{
			"200": map[string]any{"description": "Device notices and receipts", "content": content(ref("DeviceMessageListResponse"))},
		},
	}
	addOpenAPIErrorSchemas(list, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})
	paths[deviceMessagesPath] = map[string]any{"get": list}
}
