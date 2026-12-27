package httpapi

import (
	"sort"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func addADEManualSyncOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	operation := map[string]any{
		"summary":     "Sync device assignments for the configured ADE server",
		"description": "A browser call requires a live Owner or Admin session, same-origin Fetch Metadata and matching CSRF cookie/header. When bearer authentication is advertised, a full-access agent credential acts as its live issuer and sends no browser headers or cookies. Accepts only an empty JSON object; no query or Idempotency-Key. An admitted request is audited before calling the provider and starts the cooldown for this server, even if the sync fails. Agent admissions link the audit to the exact credential use. A 204 means the device observations and checkpoint committed together. This does not commission or renew a token.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  browserSessionHeaders(true),
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{}, map[string]any{})}}},
		"responses": map[string]any{
			"204": map[string]any{"description": "Device observations and checkpoint committed"},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"429": map[string]any{"description": "This server's manual sync is cooling down; no provider call was made", "headers": map[string]any{"Retry-After": map[string]any{"required": true, "schema": map[string]any{"type": "integer", "minimum": 1}}}},
			"503": map[string]any{"description": "Credential, provider or storage unavailable"},
		},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "429": "rate-limited", "503": "unavailable"})
	paths[adeManualSyncPath] = map[string]any{"post": operation}
}

func addADEReadOpenAPI(document map[string]any) {
	_, schemas := openAPIComponents(document)
	paths := document["paths"].(map[string]any)
	choice := map[string]any{
		"summary":     "Set or withdraw a device beta programme choice",
		"description": "Owner or Admin only. Select the exact programme title for offer or require. Send an empty programme for disallow or none (withdraw). Requiring a programme does not install a beta. A macOS require choice may add minimumOSVersion and minimumBuildVersion together; ADE enrolment then asks a Mac below that version to install that beta build first. Omit both, or send both empty, for no minimum. A change or clear replaces the choice.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  browserSessionHeaders(true),
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"serialNumber", "operatingSystem", "policyMode", "programme"}, map[string]any{
			"serialNumber": map[string]any{"type": "string"}, "operatingSystem": map[string]any{"type": "string", "enum": []string{"macOS", "iOS"}}, "policyMode": map[string]any{"type": "string", "enum": []string{"offer", "require", "disallow", "none"}}, "programme": map[string]any{"type": "string"},
			"minimumOSVersion": map[string]any{"type": "string"}, "minimumBuildVersion": map[string]any{"type": "string"},
		})}}},
		"responses": map[string]any{"204": map[string]any{"description": "Choice committed"}, "400": map[string]any{"description": "Invalid or ineligible choice"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable"}},
	}
	addOpenAPIErrorSchemas(choice, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	paths[betaChoicePath] = map[string]any{"post": choice}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return
	}
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	nullable := func(value any) map[string]any {
		return map[string]any{"oneOf": []any{value, map[string]any{"type": "null"}}}
	}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	text := map[string]any{"type": "string"}
	id := map[string]any{"type": "string", "format": "uuid"}
	recordID := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]+$", "maxLength": limits.CursorUTF8Bytes, "description": "Canonical unpadded base64url UTF-8 public provider serial; no channel or challenge identifier."}
	object := func(properties map[string]any) map[string]any {
		keys := make([]string, 0, len(properties))
		for key := range properties {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		return closedOpenAPIObject(keys, properties)
	}
	agent := object(map[string]any{"status": enum("verified", "high", "uncorrelated", "conflict"), "deviceId": nullable(id)})
	active := object(map[string]any{"enrolmentId": id, "activatedAt": timestamp, "agent": agent})
	pending := object(map[string]any{"state": enum("reserved", "authenticated"), "reservedAt": timestamp, "deadline": timestamp})
	history := object(map[string]any{"state": enum("expired", "superseded", "checked-out", "retired"), "at": timestamp, "enrolmentId": nullable(id)})
	enrollment := object(map[string]any{"state": enum("unknown", "pending", "active", "history", "conflict", "stale", "unproven"), "active": nullable(active), "pending": nullable(pending), "history": map[string]any{"type": "array", "items": history}})
	operation := object(map[string]any{"type": enum("added", "modified", "deleted"), "date": timestamp})
	deviceFields := map[string]any{"id": recordID, "serial": text, "model": nullable(text), "profileStatus": nullable(enum("empty", "assigned", "pushed", "removed")), "profileUuid": nullable(text), "assignedDate": nullable(timestamp), "migrationDeadline": nullable(timestamp), "lastSyncOp": nullable(operation), "assignmentState": enum("assigned", "no-longer-assigned", "unknown"), "enrollment": enrollment}
	device := object(deviceFields)
	deviceFields["profileName"] = text
	deviceFields["signIn"] = object(map[string]any{"state": enum("started", "authenticated", "issued", "failed", "abandoned"), "reason": nullable(text), "startedAt": timestamp, "signedInAt": nullable(timestamp), "user": nullable(text)})
	deviceFields["assignedByDefault"] = map[string]any{"type": "boolean", "description": "A default assignment was accepted for the profile last observed on this device."}
	deviceFields["lastRefusal"] = object(map[string]any{
		"stage": enum("enroll", "scep", "authenticate", "activate"),
		"cause": enum(
			"request-cancelled",
			"minimum-os-version-unavailable",
			"minimum-os-update-not-supported",
			"minimum-os-update-device-unavailable",
			"minimum-os-catalogue-unavailable",
			"minimum-os-no-eligible-release",
			"minimum-os-update-required",
			"minimum-os-check-unavailable",
			"minimum-os-assignment-unavailable",
			"platform-sso-continuation-invalid",
			"platform-sso-continuation-refused",
			"platform-sso-challenge-outstanding",
			"platform-sso-assignment-changed",
			"platform-sso-unavailable",
			"push-inputs-invalid",
			"push-custody-changed",
			"push-certificate-not-current",
			"identifier-generation-failed",
			"issuer-dependencies-invalid",
			"issuer-signer-missing",
			"issuer-configuration-invalid",
			"issuer-push-certificate-invalid",
			"issuer-signing-chain-invalid",
			"issuer-not-ready",
			"assignment-input-invalid",
			"device-not-assigned",
			"assignment-profile-invalid",
			"assignment-platform-mismatch",
			"device-platform-unknown",
			"profile-not-defined",
			"profile-platform-mismatch",
			"profile-configuration-invalid",
			"profile-generation-failed",
			"profile-verification-failed",
			"issuance-record-changed",
			"dependency-unavailable",
			"bridge-precondition",
			"bridge-recheck",
			"bridge-resources-changed",
			"bridge-schema-unavailable",
			"bridge-assignment-unproven",
			"bridge-assignment-evidence-missing",
			"bridge-lock-unavailable",
			"bridge-candidates-changed",
			"bridge-device-retired",
			"bridge-expired",
			"bridge-pending-unresolved",
			"bridge-state-unavailable",
			"bridge-lifecycle-mismatch",
			"bridge-operation-duplicate",
		),
		"refusedAt": timestamp,
	})
	schemas["ADEDeviceRead"] = device
	sync := object(map[string]any{"status": enum("current", "stale", "unknown"), "startedAt": nullable(timestamp), "completedAt": nullable(timestamp)})
	pageFields := map[string]any{"status": enum("observed", "no-token"), "asOf": timestamp, "sync": sync, "devices": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/ADEDeviceRead"}}, "nextCursor": nullable(recordID)}
	schemas["ADEDeviceReadPage"] = object(pageFields)
	filteredFields := make(map[string]any, len(pageFields)+1)
	for key, value := range pageFields {
		filteredFields[key] = value
	}
	filteredFields["fleetNoProfileCount"] = nullable(map[string]any{"type": "integer", "minimum": 0, "description": "All local ADE records for the registered server with no observed profile, including retained records, before any filter or cursor. Null when no server is registered."})
	schemas["ADEDeviceFilteredPage"] = object(filteredFields)
	schemas["ADEDeviceReadDetail"] = object(map[string]any{"status": enum("observed", "no-token"), "asOf": timestamp, "sync": sync, "device": nullable(map[string]any{"$ref": "#/components/schemas/ADEDeviceRead"})})
	setupSync := object(map[string]any{"status": enum("current", "stale", "unavailable"), "startedAt": nullable(timestamp), "completedAt": nullable(timestamp)})
	schemas["ADETokenStatus"] = closedOpenAPIObject([]string{"asOf", "token"}, map[string]any{
		"asOf": timestamp,
		"token": nullable(closedOpenAPIObject([]string{"serverName", "expiresAt", "expiryWindow"}, map[string]any{
			"serverName": text, "expiresAt": timestamp, "expiryWindow": nullable(enum("60d", "30d", "14d", "7d", "expired")), "sync": setupSync,
		})),
		"betaCatalogue": object(map[string]any{
			"status":     enum("available", "empty", "disabled", "unavailable"),
			"observedAt": nullable(timestamp), "lastAttemptAt": nullable(timestamp),
			"programmes": map[string]any{"type": "array", "items": object(map[string]any{"os": text, "title": text})},
		}),
	})
	operationSchema := func(summary, schema string) map[string]any {
		responses := map[string]any{"200": map[string]any{"description": "Authorized non-authorizing local snapshot", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + schema}}}}}
		for code, description := range map[string]string{"400": "Invalid request", "401": "Unauthorized", "403": "Forbidden", "404": "Record not found", "503": "Storage unavailable or bounded snapshot/response exceeded"} {
			responses[code] = map[string]any{"description": description}
		}
		value := map[string]any{"summary": summary, "description": "FleetRead reauthorized with projection in one read-only repeatable-read snapshot. DB-clock local observation recency only; no provider call, lifecycle authority or retained-lock guarantee. Assignment and enrollment are independent. No bridge means unknown, not no MDM enrollment; qualified pending means no completed ADE lineage only and may coexist with active. Current signer/issued lineage/authentication generation/enabled actual UUID/channel are required for active. Competing origins fail closed as conflict; no timestamp winner. Positive deletion retained across reset does not retire active enrollment. MDM-to-agent attribution independently requires complete current tuples. No body, Content-Type, Content-Encoding or Idempotency-Key; matching browser CSRF cookie/header even for GET; same-origin Fetch Metadata. No secret material or private handles.", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}}, "responses": responses}
		addOpenAPIErrorSchemas(value, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})
		return value
	}
	tokenStatus := operationSchema("Read recorded ADE token setup status", "ADETokenStatus")
	tokenStatus["description"] = "Requires FleetRead reauthorized in a read-only database snapshot, either with same-origin Fetch Metadata and matching browser CSRF cookie/header or with a full-access Owner or Admin agent credential. No body, query, Content-Type, Content-Encoding or Idempotency-Key. Returns a null token when no token is registered, otherwise the registered server name, expiry, shared expiry window and the local sync verdict and times when a completed receipt is recorded. If the sync read fails, the token remains readable with an unavailable sync verdict and no sync times. For the Owner or Admin it also returns the current binding's recorded beta programme display metadata, last confirmed observation and last completed attempt, or unavailable status when not confirmed. Failed lookups may retain the last confirmed list. No provider call, credential material, inventory read or lifecycle action."
	delete(tokenStatus["responses"].(map[string]any), "404")
	paths[adeTokenStatusPath] = map[string]any{"get": tokenStatus}
	list := operationSchema("List ADE observations with independent enrollment lineage", "ADEDeviceReadPage")
	list["description"] = list["description"].(string) + " The filtered view combines supplied predicates before pagination. Repeat the same filters with the continuation cursor. The count is independent of the filters and cursor. A profile is absent when its reported status is empty or removed, or the profile UUID is null or empty."
	boundedText := map[string]any{"type": "string", "minLength": 1, "maxLength": limits.CursorUTF8Bytes}
	query := func(name, description string, schema any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": false, "description": description, "schema": schema}
	}
	list["parameters"] = append(list["parameters"].([]map[string]any),
		query("cursor", "Continuation from the same view and filters.", recordID),
		query("search", "Without view only. Literal, case-insensitive match on serial, model or record ID before pagination.", map[string]any{"type": "string", "maxLength": limits.CursorUTF8Bytes}),
		query("view", "Select the filtered page with fleetNoProfileCount. Cannot be combined with search.", enum("filtered")),
		query("serial", "Filtered view only. Trimmed literal, case-insensitive serial substring.", boundedText),
		query("assignment", "Filtered view only. Exact observed assignment state.", enum("assigned", "no-longer-assigned", "unknown")),
		query("profile", "Filtered view only. none or profile: followed by the exact observed profile UUID.", boundedText),
		query("enrolment", "Filtered view only. Enrolled is active even when a pending attempt coexists. Awaiting is assigned with pending or unknown ADE enrolment, not a statement about other MDM enrolments.", enum("enrolled", "awaiting")),
		query("model", "Filtered view only. Exact observed model.", boundedText))
	listJSON := list["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	listJSON["schema"] = map[string]any{"oneOf": []any{listJSON["schema"], map[string]any{"$ref": "#/components/schemas/ADEDeviceFilteredPage"}}}
	paths["/api/v1/mdm/ade-devices"] = map[string]any{"get": list}
	for _, route := range []struct{ path, name, schema string }{
		{"/api/v1/mdm/ade-devices/{recordId}", "recordId", "ADEDeviceReadDetail"},
		{"/api/v1/mdm/enrolments/{enrolmentId}/ade", "enrolmentId", "ADEDeviceReadPage"},
		{"/api/v1/devices/{deviceId}/ade", "deviceId", "ADEDeviceReadPage"},
	} {
		value := operationSchema("Read ADE record alongside independently attributed enrollment", route.schema)
		selector := id
		if route.name == "recordId" {
			selector = recordID
		}
		value["parameters"] = append(value["parameters"].([]map[string]any), map[string]any{"name": route.name, "in": "path", "required": true, "schema": selector})
		paths[route.path] = map[string]any{"get": value}
	}
}
