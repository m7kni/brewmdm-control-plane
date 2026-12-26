package httpapi

import (
	"maps"
	"slices"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func addMDMProfileEditorOpenAPI(document map[string]any) {
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	request := closedOpenAPIObject([]string{"enrolmentId", "displayName", "profileIdentifier", "payload"}, map[string]any{
		"documentId":        map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		"enrolmentId":       map[string]any{"type": "string", "format": "uuid"},
		"displayName":       map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
		"profileIdentifier": map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
		"payload":           map[string]any{"type": "object"},
	})
	schemas["MDMPPPCEditorSaveRequest"] = request
	addPPPCResponseSchemas(schemas)
	schemas["MDMSysextEditorSaveRequest"] = request
	addSystemExtensionsResponseSchemas(schemas)
	paths := document["paths"].(map[string]any)
	paths["/api/v1/mdm/profile-editors/pppc/schema"] = map[string]any{"get": map[string]any{
		"summary":    "Read the generated PPPC editor descriptor, optionally evaluated for an enrolment",
		"parameters": []any{map[string]any{"name": "enrolmentId", "in": "query", "required": false, "schema": map[string]any{"type": "string", "format": "uuid"}}},
		"responses":  map[string]any{"200": pppcJSONResponse("Generated descriptor and optional target availability", "MDMPPPCEditorSchema")},
	}}
	paths["/api/v1/mdm/profile-editors/pppc/{documentId}"] = map[string]any{"get": map[string]any{
		"summary":    "Read the current immutable PPPC document revision",
		"parameters": []any{map[string]any{"name": "documentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}},
		"responses":  map[string]any{"200": pppcJSONResponse("Current PPPC document with immutable revision history", "MDMPPPCEditorDocumentResponse")},
	}}
	paths["/api/v1/mdm/profile-editors/pppc"] = map[string]any{"post": map[string]any{
		"summary":     "Create or revise a PPPC document and persist its route intent",
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMPPPCEditorSaveRequest"}}}},
		"responses":   map[string]any{"202": pppcJSONResponse("Document revision and assignment persisted, device effect not established", "MDMPPPCEditorSaveResponse")},
	}}
	paths["/api/v1/mdm/profile-editors/sysext/schema"] = map[string]any{"get": map[string]any{
		"summary":    "Read the generated system-extensions editor descriptor, optionally evaluated for an enrolment",
		"parameters": []any{map[string]any{"name": "enrolmentId", "in": "query", "required": false, "schema": map[string]any{"type": "string", "format": "uuid"}}},
		"responses":  map[string]any{"200": pppcJSONResponse("Generated descriptor and optional target availability", "MDMSysextEditorSchema")},
	}}
	paths["/api/v1/mdm/profile-editors/sysext/{documentId}"] = map[string]any{"get": map[string]any{
		"summary":    "Read the current immutable system-extensions document revision",
		"parameters": []any{map[string]any{"name": "documentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}},
		"responses":  map[string]any{"200": pppcJSONResponse("Current system-extensions document and revision history", "MDMSysextEditorDocumentResponse")},
	}}
	paths["/api/v1/mdm/profile-editors/sysext"] = map[string]any{"post": map[string]any{
		"summary":     "Create or revise a system-extensions document and persist its route intent",
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMSysextEditorSaveRequest"}}}},
		"responses":   map[string]any{"202": pppcJSONResponse("Document and assignment persisted, device effect not established", "MDMSysextEditorSaveResponse")},
	}}
	for _, path := range []string{"/api/v1/mdm/profile-editors/pppc/schema", "/api/v1/mdm/profile-editors/pppc/{documentId}", "/api/v1/mdm/profile-editors/pppc", "/api/v1/mdm/profile-editors/sysext/schema", "/api/v1/mdm/profile-editors/sysext/{documentId}", "/api/v1/mdm/profile-editors/sysext"} {
		for method, value := range paths[path].(map[string]any) {
			operation := value.(map[string]any)
			operation["security"] = []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
			parameters, _ := operation["parameters"].([]any)
			parameters = append(parameters, map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}, map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}})
			if method == "post" {
				operation["description"] = "Requires fresh operations.create authority revalidated inside one locked transaction. Saves immutable profile/document history and a desired assignment. Acceptance does not establish device effect. Replays bind actor, source, enrolment and exact bytes and return the original response."
				parameters = append(parameters, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}}, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()})
			} else {
				operation["description"] = "Requires operations.read and the paired browser session and CSRF cookies. Content-Type and a request body are forbidden."
			}
			if path == mdmPPPCEditorPath+"/schema" {
				operation["description"] = "Requires operations.read. Use a browser session with CSRF, or an Owner- or Admin-issued agent:operations credential. For bearer requests omit browser headers and cookies. Content-Type and a request body are forbidden."
			}
			if path == mdmPPPCEditorPath && method == "post" {
				operation["description"] = operation["description"].(string) + " Use a browser session with CSRF or an Owner- or Admin-issued agent:operations credential without browser headers or cookies. Use a custom profile identifier; the server assigns the compiled identifier."
			}
			operation["parameters"] = parameters
			responses := operation["responses"].(map[string]any)
			for code, description := range map[string]string{"400": "Invalid request", "401": "Unauthorized", "403": "Forbidden", "409": "Identity or idempotency conflict", "503": "Dependency unavailable"} {
				responses[code] = map[string]any{"description": description}
			}
			errorCodes := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"}
			if path == "/api/v1/mdm/profile-editors/pppc/{documentId}" || path == "/api/v1/mdm/profile-editors/sysext/{documentId}" {
				responses["404"] = map[string]any{"description": "Document not found or not visible"}
				errorCodes["404"] = "not-found"
			}
			addOpenAPIErrorSchemas(operation, errorCodes)
			if method == "post" {
				addEditorSaveRefusalOpenAPI(operation)
			}
		}
	}
	addPPPCBackupOpenAPI(paths, schemas)
}

func addPPPCBackupOpenAPI(paths, schemas map[string]any) {
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return
	}
	requirementBytes, err := adminapi.PPPCCodeRequirementUTF8BytesV1()
	if err != nil {
		return
	}
	id := map[string]any{"type": "string", "format": "uuid"}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": limits.GeneralStringUTF8Bytes}
	spec := closedOpenAPIObject([]string{"name", "profileIdentifier", "enrolmentId", "pppc"}, map[string]any{
		"name": map[string]any{"type": "string", "minLength": 1, "maxLength": profiles.EditorDisplayNameMaxBytes}, "profileIdentifier": text,
		"enrolmentId": id, "pppc": fleetPPPCServicesOpenAPI(map[string]any{"type": "string", "maxLength": limits.GeneralStringUTF8Bytes}, requirementBytes),
	})
	schemas["MDMPPPCBackupRestoreRequest"] = closedOpenAPIObject([]string{"apiVersion", "kind", "key", "desiredState", "spec"}, map[string]any{
		"apiVersion": map[string]any{"const": fleetconfig.APIVersion}, "kind": map[string]any{"const": "MDMEditorProfile"},
		"key":          map[string]any{"type": "string", "maxLength": limits.ResourceKeyASCIIBytes, "pattern": "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"},
		"desiredState": map[string]any{"const": "present"}, "spec": spec,
	})
	save := paths["/api/v1/mdm/profile-editors/pppc"].(map[string]any)["post"].(map[string]any)
	operation := maps.Clone(save)
	operation["summary"] = "Restore an enrolment-targeted PPPC resource from a fleet export"
	operation["description"] = "Requires fresh operations.create authority with browser session and CSRF cookies, or a full-access Owner or Admin agent credential. Send one exported PPPC resource file, not the fleet root or transport envelope. The path enrolment is the destination; the resource's source enrolment is not applied. An existing assignment identity is a 409, not an update. A 202 reports evaluation_pending, not installation."
	operation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMPPPCBackupRestoreRequest"}}}}
	operation["parameters"] = append(slices.Clone(save["parameters"].([]any)), map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": id})
	paths[mdmPPPCBackupRestorePath] = map[string]any{"post": operation}
}

func addSystemExtensionsResponseSchemas(schemas map[string]any) {
	// Reuse the established envelope/metadata shapes without changing the
	// PPPC payload contract. These are wire shapes, not client authority.
	pppcSchema := schemas["MDMPPPCEditorSchema"].(map[string]any)["properties"].(map[string]any)
	schemas["MDMSysextEditorSchema"] = closedOpenAPIObject([]string{"appleRevision", "payloadType", "fields"}, map[string]any{
		"appleRevision": pppcSchema["appleRevision"], "payloadType": map[string]any{"const": "com.apple.system-extension-policy"}, "target": pppcSchema["target"], "fields": pppcSchema["fields"],
	})
	pppcDoc := schemas["MDMPPPCEditorDocument"].(map[string]any)
	properties := make(map[string]any)
	for key, value := range pppcDoc["properties"].(map[string]any) {
		properties[key] = value
	}
	strings := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	properties["payload"] = map[string]any{"type": "object", "additionalProperties": map[string]any{"oneOf": []map[string]any{
		{"type": "boolean"}, strings, {"type": "object", "additionalProperties": strings},
	}}}
	doc := closedOpenAPIObject(pppcDoc["required"].([]string), properties)
	schemas["MDMSysextEditorDocument"] = doc
	schemas["MDMSysextEditorDocumentResponse"] = closedOpenAPIObject([]string{"document"}, map[string]any{"document": doc})
	schemas["MDMSysextEditorSaveResponse"] = closedOpenAPIObject([]string{"document", "assignment"}, map[string]any{"document": doc, "assignment": schemas["MDMProfileDelivery"]})
}

func pppcJSONResponse(description, name string) map[string]any {
	return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + name}}}}
}

func addPPPCResponseSchemas(schemas map[string]any) {
	str := map[string]any{"type": "string"}
	id := map[string]any{"type": "string", "format": "uuid"}
	boolean := map[string]any{"type": "boolean"}
	strings := map[string]any{"type": "array", "items": str}
	targetKeys := []string{"OS", "OSVersion", "Channel", "Enrollment", "Scope"}
	targetProperties := make(map[string]any, len(targetKeys))
	for _, key := range targetKeys {
		targetProperties[key] = str
	}
	support := closedOpenAPIObject([]string{"OS", "Introduced", "Deprecated", "Removed", "DeviceChannel", "UserChannel", "UserEnrollmentMode", "AllowedEnrollments", "AllowedScopes", "AccessRight", "Supervised", "RequiresADE", "SharedIPadMode", "SharedIPadDeviceChannel", "SharedIPadUserChannel", "SharedIPadAllowedScopes"}, map[string]any{
		"OS": str, "Introduced": str, "Deprecated": str, "Removed": str, "UserEnrollmentMode": str, "AccessRight": str, "SharedIPadMode": str,
		"DeviceChannel": map[string]any{"type": []string{"boolean", "null"}}, "UserChannel": map[string]any{"type": []string{"boolean", "null"}},
		"AllowedEnrollments": map[string]any{"type": []string{"array", "null"}, "items": str}, "AllowedScopes": map[string]any{"type": []string{"array", "null"}, "items": str},
		"Supervised": map[string]any{"type": []string{"boolean", "null"}}, "RequiresADE": map[string]any{"type": []string{"boolean", "null"}},
		"SharedIPadDeviceChannel": map[string]any{"type": []string{"boolean", "null"}}, "SharedIPadUserChannel": map[string]any{"type": []string{"boolean", "null"}},
		"SharedIPadAllowedScopes": map[string]any{"type": []string{"array", "null"}, "items": str},
	})
	field := closedOpenAPIObject([]string{"path", "wireKey", "title", "help", "valueType", "required", "support", "available"}, map[string]any{
		"path": str, "wireKey": str, "title": str, "help": str, "valueType": str, "required": boolean, "available": boolean, "default": str, "range": strings, "arrayItem": str, "reason": str, "support": map[string]any{"type": "array", "items": support},
	})
	schemas["MDMPPPCEditorSchema"] = closedOpenAPIObject([]string{"appleRevision", "payloadType", "fields"}, map[string]any{
		"appleRevision": map[string]any{"type": "string", "pattern": "^[0-9a-f]{40}$"}, "payloadType": map[string]any{"const": "com.apple.TCC.configuration-profile-policy"}, "target": closedOpenAPIObject(targetKeys, targetProperties), "fields": map[string]any{"type": "array", "minItems": 1, "items": field},
	})
	revision := closedOpenAPIObject([]string{"id", "profileId", "displayName", "createdAt"}, map[string]any{"id": id, "profileId": id, "displayName": str, "createdAt": map[string]any{"type": "string", "format": "date-time"}})
	doc := closedOpenAPIObject([]string{"id", "revisionId", "profileId", "enrolmentId", "profileIdentifier", "profileUuid", "payloadUuid", "displayName", "payload"}, map[string]any{
		"id": id, "revisionId": id, "profileId": id, "enrolmentId": id, "profileIdentifier": str, "profileUuid": id, "payloadUuid": id, "displayName": str,
		"payload":   closedOpenAPIObject([]string{"Services"}, map[string]any{"Services": map[string]any{"type": "object", "minProperties": 1, "additionalProperties": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": []string{"string", "boolean"}}}}}}),
		"revisions": map[string]any{"type": "array", "items": revision},
	})
	route := map[string]any{"type": "string", "enum": []string{"imperative", "declarative"}}
	nullableID := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	delivery := closedOpenAPIObject([]string{"id", "profileId", "profileIdentifier", "profileUuid", "displayName", "payloadTypes", "commandUuid", "source", "requestedAt"}, map[string]any{
		"id": nullableID, "profileId": id, "profileIdentifier": str, "profileUuid": id, "displayName": str, "payloadTypes": strings, "commandUuid": nullableID,
		"source": map[string]any{"enum": []string{"raw_upload", "editor_pppc", "editor_sysext", "layer_compiled", "editor_filevault", "patcher_publication"}}, "requestedAt": map[string]any{"type": "string", "format": "date-time"}, "state": str, "status": str,
		"rejectionReason":   layerRejectionReasonOpenAPI(),
		"sentAt":            map[string]any{"type": "string", "format": "date-time", "description": "Last recorded dispatch time for this command on this enrolment."},
		"downloadAvailable": map[string]any{"const": true, "description": "The delivery is eligible for exact-profile download; the download checks the stored evidence and bytes again."},
		"downloadEvidence":  map[string]any{"const": "declarative-fetch", "description": "An authenticated fetch supports this available download even without a command dispatch time. It does not establish installation."},
		"resultReceivedAt":  map[string]any{"type": "string", "format": "date-time", "description": "Server receipt time of the command result shown here."},
		"assignmentId":      id, "generation": map[string]any{"type": "integer", "minimum": 1}, "selectedRoute": route, "transitionState": str, "declarationId": id, "effectiveProfileId": id, "effectiveRoute": route, "documentId": id, "layerAssignmentId": id, "layerRevision": map[string]any{"type": "integer", "minimum": 1}, "layerConflict": mdmLayerConflictOpenAPI(),
	})
	schemas["MDMPPPCEditorDocument"] = doc
	schemas["MDMProfileDelivery"] = delivery
	schemas["MDMPPPCEditorDocumentResponse"] = closedOpenAPIObject([]string{"document"}, map[string]any{"document": doc})
	schemas["MDMPPPCEditorSaveResponse"] = closedOpenAPIObject([]string{"document", "assignment"}, map[string]any{"document": doc, "assignment": delivery})
}
