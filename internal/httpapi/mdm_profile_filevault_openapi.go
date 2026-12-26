package httpapi

import adminapi "github.com/m7kni/brewmdm-control-plane/api"

// Persisted deliveries remain readable through the generic profile list even
// when optional FileVault authoring operations are disabled.
func addMDMFileVaultDeliveryOpenAPI(document map[string]any) {
	_, schemas := openAPIComponents(document)
	delivery, ok := schemas["MDMProfileDelivery"].(map[string]any)
	if !ok {
		return
	}
	fields := delivery["properties"].(map[string]any)
	sources := fields["source"].(map[string]any)["enum"].([]string)
	for _, source := range []string{"editor_filevault", "layer_compiled"} {
		found := false
		for _, existing := range sources {
			found = found || existing == source
		}
		if !found {
			sources = append(sources, source)
		}
	}
	fields["source"] = map[string]any{"enum": sources}
	id := map[string]any{"type": "string", "format": "uuid"}
	fields["profileId"] = map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	fields["profileUuid"] = map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	delivery["allOf"] = []any{map[string]any{"if": map[string]any{"properties": map[string]any{"profileId": map[string]any{"type": "null"}}}, "then": map[string]any{"required": []string{"documentId", "layerAssignmentId", "layerRevision"}, "properties": map[string]any{"source": map[string]any{"const": "editor_filevault"}, "profileUuid": map[string]any{"type": "null"}, "id": map[string]any{"type": "null"}, "commandUuid": map[string]any{"type": "null"}, "payloadTypes": map[string]any{"maxItems": 0}}}, "else": map[string]any{"properties": map[string]any{"profileId": id, "profileUuid": id}}}}
}

func addMDMFileVaultOpenAPI(document map[string]any, editor, schedule, resolution bool) {
	_, schemas := openAPIComponents(document)
	id := map[string]any{"type": "string", "format": "uuid"}
	str := map[string]any{"type": "string"}
	count := map[string]any{"type": "integer", "minimum": 0, "maximum": 8}
	if editor {
		payload := closedOpenAPIObject([]string{"mode", "location"}, map[string]any{"mode": map[string]any{"enum": []string{"enforce", "escrow_only", "exclude"}}, "location": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}, "deferForceAtUserLoginMaxBypassAttempts": map[string]any{"type": "integer", "minimum": -1, "maximum": 9999}, "deferDontAskAtUserLogout": map[string]any{"type": "boolean"}, "showRecoveryKey": map[string]any{"type": "boolean"}})
		schemas["MDMFileVaultSaveRequest"] = closedOpenAPIObject([]string{"enrolmentId", "displayName", "profileIdentifier", "payload"}, map[string]any{"documentId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}, "enrolmentId": id, "displayName": str, "profileIdentifier": str, "payload": payload})
		doc := closedOpenAPIObject([]string{"id", "revisionId", "profileId", "enrolmentId", "displayName", "profileIdentifier", "profileUuid", "escrowUuid", "certificateUuid", "escrowEpoch", "payload"}, map[string]any{"id": id, "revisionId": id, "profileId": id, "enrolmentId": id, "displayName": str, "profileIdentifier": str, "profileUuid": id, "escrowUuid": id, "certificateUuid": id, "enableUuid": id, "escrowEpoch": map[string]any{"type": "integer", "minimum": 1}, "payload": payload})
		presentPayload := closedOpenAPIObject([]string{"mode", "location"}, map[string]any{"mode": map[string]any{"enum": []string{"enforce", "escrow_only"}}, "location": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}, "deferForceAtUserLoginMaxBypassAttempts": map[string]any{"type": "integer", "minimum": -1, "maximum": 9999}, "deferDontAskAtUserLogout": map[string]any{"type": "boolean"}, "showRecoveryKey": map[string]any{"type": "boolean"}})
		doc["properties"].(map[string]any)["payload"] = presentPayload
		absentDoc := closedOpenAPIObject([]string{"id", "revisionId", "profileId", "enrolmentId", "displayName", "profileIdentifier", "profileUuid", "escrowUuid", "certificateUuid", "escrowEpoch", "payload"}, map[string]any{"id": id, "revisionId": id, "profileId": map[string]any{"type": "null"}, "enrolmentId": id, "displayName": str, "profileIdentifier": str, "profileUuid": id, "escrowUuid": id, "certificateUuid": map[string]any{"type": "null"}, "escrowEpoch": map[string]any{"type": "null"}, "payload": closedOpenAPIObject([]string{"mode", "location"}, map[string]any{"mode": map[string]any{"const": "exclude"}, "location": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}})})
		// Every document carries its scheduled rotation interval, null for none.
		interval := map[string]any{"type": []string{"integer", "null"}, "minimum": 1}
		for _, candidate := range []map[string]any{doc, absentDoc} {
			candidate["properties"].(map[string]any)["rotationIntervalMonths"] = interval
			candidate["required"] = append(candidate["required"].([]string), "rotationIntervalMonths")
		}
		doc = map[string]any{"oneOf": []any{doc, absentDoc}}
		schemas["MDMFileVaultDocument"] = doc
		schemas["MDMFileVaultDocumentResponse"] = closedOpenAPIObject([]string{"document"}, map[string]any{"document": doc})
		if delivery, ok := schemas["MDMProfileDelivery"]; ok {
			schemas["MDMFileVaultSaveResponse"] = closedOpenAPIObject([]string{"document", "assignment"}, map[string]any{"document": doc, "assignment": delivery})
		}
		schemas["MDMFileVaultAnomalies"] = closedOpenAPIObject([]string{"deviceChannelId", "heldCount", "anomalyAuditIds"}, map[string]any{"deviceChannelId": str, "heldCount": count, "anomalyAuditIds": map[string]any{"type": "array", "items": id}})
	}
	paths := document["paths"].(map[string]any)
	if editor {
		paths["/api/v1/mdm/profile-editors/filevault/schema"] = map[string]any{"get": map[string]any{"summary": "Read the generated FileVault profile fields, optionally evaluated for an enrolment", "parameters": []any{map[string]any{"name": "enrolmentId", "in": "query", "required": false, "schema": id}}, "responses": map[string]any{"200": map[string]any{"description": "Generated field support; omits target when enrolmentId is not supplied"}}}}
		paths["/api/v1/mdm/profile-editors/filevault/{documentId}"] = map[string]any{"get": map[string]any{"summary": "Read a FileVault editor document without certificate bytes", "parameters": []any{map[string]any{"name": "documentId", "in": "path", "required": true, "schema": id}}, "responses": map[string]any{"200": pppcJSONResponse("Current editor document", "MDMFileVaultDocumentResponse")}}}
		paths["/api/v1/mdm/profile-editors/filevault"] = map[string]any{"post": map[string]any{"summary": "Save FileVault document under instance escrow custody", "description": "Requires fresh operations.create confirmation on a browser session covering the target enrolment or a live agent credential with operations.create. The first qualifying save may set up escrow through the existing custody service. The document and setup audit commit together. The editor does not reveal a recovery key or replace an escrow epoch.", "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMFileVaultSaveRequest"}}}}, "responses": map[string]any{"202": pppcJSONResponse("FileVault document and assignment saved; device effect not established", "MDMFileVaultSaveResponse")}}}
		paths["/api/v1/mdm/filevault/enrolments/{enrolmentId}/anomalies"] = map[string]any{"get": map[string]any{"summary": "Read open FileVault anomalies and unrevealable held count", "parameters": []any{map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": id}}, "responses": map[string]any{"200": pppcJSONResponse("Current anomaly confirmation facts", "MDMFileVaultAnomalies")}}}
	}
	if schedule {
		limits, err := adminapi.FileVaultRotationLimitsV1()
		if err == nil {
			months := map[string]any{"type": "integer", "minimum": limits.IntervalMonthsMinimum, "maximum": limits.IntervalMonthsMaximum}
			schemas["MDMFileVaultRotationSchedule"] = closedOpenAPIObject([]string{"documentId", "intervalMonths"}, map[string]any{"documentId": id, "intervalMonths": map[string]any{"type": []string{"integer", "null"}, "minimum": limits.IntervalMonthsMinimum, "maximum": limits.IntervalMonthsMaximum}})
			paths[mdmFileVaultRotationSchedulePath] = map[string]any{"put": map[string]any{"summary": "Set or clear the scheduled FileVault personal recovery key rotation interval of one FileVault document", "description": "Requires fresh operations.create confirmation covering the document's target, double-submit CSRF and canonical same-origin JSON; no Idempotency-Key, since setting the interval it already has changes nothing. Published only while FileVault escrow is enabled. intervalMonths sets the interval in whole months within the fileVaultRotationInterval bounds of api/admin-api-limits.v1.json; an empty object clears it. An exclusion document cannot carry one. The server then queues RotateFileVaultKey through the on-demand rotation custody for each device whose effective FileVault document this is, once its current escrowed key is that many calendar months old (UTC), retrying a failed attempt once a retry spacing, and raises one mdm.filevault.rotation-alarm notification per due cycle for a failed attempt and one for a rotation still not done after the overdue grace. Each change writes one mdm.filevault.rotation-schedule-set audit event (document id and interval only).", "parameters": []any{map[string]any{"name": "documentId", "in": "path", "required": true, "schema": id}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"intervalMonths": months}}}}}, "responses": map[string]any{"200": pppcJSONResponse("The document's rotation interval", "MDMFileVaultRotationSchedule")}}}
		}
	}
	if resolution {
		schemas["MDMFileVaultResolution"] = closedOpenAPIObject([]string{"heldCount", "openCount", "shredded"}, map[string]any{"heldCount": count, "openCount": count, "shredded": count})
		paths["/api/v1/mdm/filevault/devices/{deviceChannelId}/anomalies/{anomalyAuditId}/resolve"] = map[string]any{"post": map[string]any{"summary": "Resolve one FileVault anomaly as a recently confirmed Owner or Admin; shred held keys only when last open anomaly closes", "parameters": []any{map[string]any{"name": "deviceChannelId", "in": "path", "required": true, "schema": str}, map[string]any{"name": "anomalyAuditId", "in": "path", "required": true, "schema": id}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"heldCount"}, map[string]any{"heldCount": count})}}}, "responses": map[string]any{"200": pppcJSONResponse("Committed resolution and shred count", "MDMFileVaultResolution")}}}
		timestamp := map[string]any{"type": "string", "format": "date-time"}
		schemas["MDMFileVaultRotationReceipt"] = closedOpenAPIObject([]string{"rotationId", "deviceChannelId", "enrolmentId", "commandUuid", "fromGeneration", "state", "requestedAt", "expiresAt"}, map[string]any{"rotationId": id, "deviceChannelId": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}, "enrolmentId": id, "commandUuid": id, "fromGeneration": map[string]any{"type": "integer", "minimum": 1}, "state": map[string]any{"const": "queued"}, "requestedAt": timestamp, "expiresAt": timestamp})
		paths[mdmFileVaultRotationPath] = map[string]any{"post": map[string]any{"summary": "Queue an on-demand FileVault personal recovery key rotation as Owner or Admin", "description": "Requires recent confirmation on the current browser session (with the identity provider on an OIDC-only server, otherwise with the native Owner credential), double-submit CSRF and canonical same-origin JSON with an empty object body. Published only while FileVault escrow is enabled. The device must have an escrowed_verified or stale FileVault verdict with a current escrow record, no open anomaly, no rotation in flight, DeviceLockAndRemovePasscode issued and a macOS device-channel target Apple's tables allow RotateFileVaultKey on. The queued command holds only a sealed placeholder; the current recovery key is opened only when the connect queue builds the command for the device. The command acknowledgement does not finish the rotation: the new key must be escrowed and verified. 202 means queued for 24 hours, never executed. One mdm.filevault.rotation-requested audit event (rotation id and from-generation, never a key) commits with the request. The response never carries key material.", "parameters": []any{map[string]any{"name": "deviceChannelId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{}, map[string]any{})}}}, "responses": map[string]any{"202": pppcJSONResponse("Queued rotation receipt", "MDMFileVaultRotationReceipt")}}}
	}
	for _, name := range []string{"/api/v1/mdm/profile-editors/filevault/schema", "/api/v1/mdm/profile-editors/filevault/{documentId}", "/api/v1/mdm/profile-editors/filevault", "/api/v1/mdm/filevault/enrolments/{enrolmentId}/anomalies", "/api/v1/mdm/filevault/devices/{deviceChannelId}/anomalies/{anomalyAuditId}/resolve", mdmFileVaultRotationPath, mdmFileVaultRotationSchedulePath} {
		ops, ok := paths[name].(map[string]any)
		if !ok {
			continue
		}
		for method, value := range ops {
			op := value.(map[string]any)
			op["security"] = []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
			parameters, _ := op["parameters"].([]any)
			parameters = append(parameters, map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": str}, map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}})
			if method == "post" || method == "put" {
				parameters = append(parameters, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}})
				if name == "/api/v1/mdm/profile-editors/filevault" {
					parameters = append(parameters, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()})
				}
			}
			op["parameters"] = parameters
			responses := op["responses"].(map[string]any)
			for code, description := range map[string]string{"400": "Invalid request", "401": "Unauthorized", "403": "Fresh operations.create or Owner or Admin authority required for mutations", "409": "Conflicting source, changed held count, or an ineligible or busy rotation target", "503": "Dependency unavailable"} {
				responses[code] = map[string]any{"description": description}
			}
			errorCodes := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"}
			if name == "/api/v1/mdm/profile-editors/filevault/{documentId}" {
				responses["404"] = map[string]any{"description": "Document not found or not visible"}
				errorCodes["404"] = "not-found"
			}
			addOpenAPIErrorSchemas(op, errorCodes)
			if name == mdmFileVaultRotationPath {
				forbidden := responses["403"].(map[string]any)
				forbidden["description"] = "Owner or Admin role and recent confirmation required. Returns step-up-required when only the confirmation is too old; confirm in place before retrying."
				forbidden["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
					ownerErrorBodyOpenAPI("forbidden"), ownerErrorBodyOpenAPI(stepUpRequiredCode),
				}}}}
			}
			if method == "post" && name == "/api/v1/mdm/profile-editors/filevault" {
				addEditorSaveRefusalOpenAPI(op)
				addFileVaultCompetingProfileOpenAPI(op)
			}
		}
	}
}

// addFileVaultCompetingProfileOpenAPI publishes the one member the save route's
// 409 adds to the owner error body: the identifier of the FileVault profile that
// already holds the enrolment, which is the fact an operator needs to resolve
// the conflict. It is optional because every other conflict omits it.
func addFileVaultCompetingProfileOpenAPI(operation map[string]any) {
	schema := ownerErrorBodyOpenAPI("invalid-state")
	schema["properties"].(map[string]any)["profileIdentifier"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "description": "Present only when another FileVault profile already holds the enrolment: that profile's identifier."}
	operation["responses"].(map[string]any)["409"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": schema}}
}
