package httpapi

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func addMDMDeclarationsReadOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []map[string]any{schema, {"type": "null"}}}
	}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	identifier := map[string]any{"type": "string", "format": "uuid"}
	text := map[string]any{"type": "string"}
	collectionStatus := map[string]any{"type": "string", "enum": []string{"empty", "complete", "partial"}}
	details := nullable(map[string]any{"type": "object", "additionalProperties": true, "description": "The structured details dictionary the device attached to the reason, as reported, except that a member whose key name is secret-bearing carries the string [masked]. Null when the device sent none."})
	reason := closedOpenAPIObject([]string{"code", "description", "details"}, map[string]any{"code": text, "description": text, "details": details})
	reported := closedOpenAPIObject([]string{"state", "revisionId", "active", "valid", "reasons", "observedAt"}, map[string]any{
		"state":      map[string]any{"type": "string", "enum": []string{"pending", "stale-token", "invalid", "inactive", "matched"}, "description": "The server's classification of the device's report against the current revision."},
		"revisionId": map[string]any{"oneOf": []map[string]any{identifier, {"type": "null"}}, "description": "Stored revision identified by this declaration's current-generation device report; null when the reported token does not uniquely identify a stored revision of this declaration. Not a send receipt."},
		"active":     nullable(map[string]any{"type": "boolean"}),
		"valid":      nullable(text),
		"reasons":    map[string]any{"type": "array", "items": reason, "description": "Every reason the device reported in management.declarations, in full."},
		"observedAt": nullable(timestamp),
	})
	assignment := closedOpenAPIObject([]string{"enrolmentId", "assignedAt", "ownership", "channel", "observationStatus", "lastReportAt", "lastFullReportAt", "manifestRecomputeFailedAt", "evidenceDeviceId", "deviceName", "sentAt", "sentRevisionId", "reported"}, map[string]any{
		"enrolmentId": identifier, "assignedAt": timestamp, "ownership": map[string]any{"type": "string", "enum": []string{"direct", "cohort", "all-devices"}, "description": "cohort means a cohort owns the row: a direct unassignment is refused with 409 cohort-owned-assignment. all-devices means a fleet-wide layer assignment owns it: a direct unassignment is refused with 409 standing-owned-assignment. The console must not offer to remove either."}, "channel": map[string]any{"type": "string", "enum": []string{"device", "user"}},
		"observationStatus": map[string]any{"type": "string", "enum": []string{"reported", "unavailable"}},
		"lastReportAt":      nullable(timestamp), "lastFullReportAt": nullable(timestamp), "manifestRecomputeFailedAt": nullable(timestamp), "evidenceDeviceId": nullable(identifier),
		"deviceName":     nullable(text),
		"sentAt":         map[string]any{"oneOf": []map[string]any{timestamp, {"type": "null"}}, "description": "Time of the last declaration payload response written for this assignment in the current authentication generation. Not proof of device receipt or application."},
		"sentRevisionId": nullable(identifier), "reported": nullable(reported),
	})
	item := closedOpenAPIObject([]string{"id", "identifier", "class", "type", "origin", "revisionId", "configuredAt", "assignmentsStatus", "assignments"}, map[string]any{
		"id": identifier, "identifier": text, "class": map[string]any{"type": "string", "enum": []string{"configuration", "activation", "asset", "management"}}, "type": text, "origin": text,
		"revisionId": nullable(identifier), "configuredAt": nullable(timestamp), "assignmentsStatus": collectionStatus, "assignments": map[string]any{"type": "array", "maxItems": 100, "items": assignment},
	})
	response := closedOpenAPIObject([]string{"status", "readAt", "items"}, map[string]any{"status": collectionStatus, "readAt": timestamp, "items": map[string]any{"type": "array", "maxItems": 100, "items": item}})
	path, ok := paths["/api/v1/mdm/declarations"].(map[string]any)
	if !ok {
		path = map[string]any{}
		paths["/api/v1/mdm/declarations"] = path
	}
	documentResponse := closedOpenAPIObject([]string{"declarationId", "revisionId", "identifier", "type", "payload"}, map[string]any{
		"declarationId": identifier, "revisionId": identifier, "identifier": text, "type": text, "payload": map[string]any{"type": "object", "additionalProperties": true},
	})
	blockedDocument := closedOpenAPIObject([]string{"error"}, map[string]any{
		"error": map[string]any{"const": "not_found"},
		"reason": map[string]any{"type": "string", "enum": []string{
			string(declarative.DocumentGroupManaged), string(declarative.DocumentUnsupported), string(declarative.DocumentProtectedValues),
		}},
		"requestId": text, "retryable": map[string]any{"type": "boolean"},
	})
	paths["/api/v1/mdm/declarations/{declarationId}/document"] = map[string]any{"get": map[string]any{
		"summary":     "Reopen the current operator document of an editable declaration",
		"description": "Requires fresh native Owner or Admin authority re-resolved and locked in the same transaction as the current revision read; fleet.read and operations.create alone are insufficient. Only the fourteen admitted productivity/privacy configuration types, package configurations, management properties, organisation information, and supported file-backed data and credential assets or explicitly public data references, with operator origin and no cohort-owned assignment, are admitted. A package, properties or organisation information payload holding a member the masking list hides is refused whole. For a private asset the payload projects only MDM authentication, the base media type and any supported keychain accessibility setting. No private locator, file bytes, credential value, size or digest is returned. Public data references retain their public URL and integrity metadata without a fetch. Screen-sharing credential references remain identifiers. No revision selector, query, body, Content-Type or Idempotency-Key is accepted. The broad collection remains payload-free.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  []map[string]any{{"name": "declarationId", "in": "path", "required": true, "schema": identifier}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Current document or asset edit metadata; no-store", "content": map[string]any{"application/json": map[string]any{"schema": documentResponse}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Fresh native Owner or Admin authority required"}, "404": map[string]any{"description": "No admitted current operator document. A known blocked document can identify its edit restriction by reason.", "content": map[string]any{"application/json": map[string]any{"schema": blockedDocument}}}, "503": map[string]any{"description": "Unavailable"},
		},
	}}
	addMDMDeclarationAssignmentsReadOpenAPI(paths, identifier, timestamp, text, nullable)
	addMDMProfileTargetsOpenAPI(paths, identifier, timestamp, text, nullable)
	addMDMDeclarationDriftOpenAPI(paths, identifier, timestamp, text, nullable)
	path["get"] = map[string]any{
		"summary":     "Read configured declarations and per-enrolment delivery evidence",
		"description": "Requires the existing fleet.read capability (owner, admin, operator and auditor). The optional canonical declarationId restricts the bounded read to one declaration. Assignment, the last payload response in the current authentication generation and the declaration-specific device observation are independent; none substitutes for another. The installation database is the isolation boundary; no tenant selector is accepted. Payloads, assets and credentials are not returned.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  []map[string]any{{"name": "declarationId", "in": "query", "schema": identifier}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Bounded configured intent; partial means truncation or a missing current revision, not successful device application", "content": map[string]any{"application/json": map[string]any{"schema": response}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable; no empty collection is substituted"},
		},
	}
}

// addMDMDeclarationAssignmentsReadOpenAPI describes the per-declaration
// assignments page. Its page size and cursor bound come from
// api/admin-api-limits.v1.json, never from a literal here.
func addMDMDeclarationAssignmentsReadOpenAPI(paths map[string]any, identifier, timestamp, text map[string]any, nullable func(map[string]any) map[string]any) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return
	}
	cursor := map[string]any{"type": "string", "format": "uuid", "maxLength": limits.CursorUTF8Bytes}
	item := closedOpenAPIObject([]string{"enrolmentId", "assignedAt", "ownership"}, map[string]any{
		"enrolmentId": identifier, "assignedAt": timestamp,
		"ownership": map[string]any{"type": "string", "enum": []string{"direct", "cohort", "all-devices"}, "description": "direct: an operator assignment. cohort: held by a cohort workload; the cohort routes own its removal. all-devices: held by a fleet-wide layer assignment; retracting it or excluding a group removes it."},
	})
	page := closedOpenAPIObject([]string{"declarationId", "readAt", "items", "nextCursor"}, map[string]any{
		"declarationId": identifier, "readAt": timestamp,
		"items":      map[string]any{"type": "array", "maxItems": limits.PageItems, "items": item},
		"nextCursor": nullable(cursor),
	})
	operation := map[string]any{
		"summary":     "Page the enrolments one declaration is assigned to",
		"description": "Requires the existing fleet.read capability (owner, admin, operator and auditor), reauthorized in the page transaction. Every assignment of the declaration is listed, direct and cohort-owned, in ascending enrolment UUID order, pageItems at a time. A declaration with no assignments returns an empty page; an unknown declaration is a 404. The single optional cursor is the last returned canonical lowercase enrolment UUID, which is nextCursor; a null nextCursor is the last page. Unknown or duplicate query members, a malformed cursor, a body, Content-Type or Idempotency-Key are a 400. The read is value-free: no payload, asset, credential, device name or channel report. No cross-page snapshot under concurrent assignment changes. The serialized page is bounded by responseBytes.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "declarationId", "in": "path", "required": true, "schema": identifier},
			{"name": "cursor", "in": "query", "required": false, "schema": cursor},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"responses": map[string]any{
			"200": map[string]any{"description": "One page of assignments; no-store", "content": map[string]any{"application/json": map[string]any{"schema": page}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Unknown declaration"}, "503": map[string]any{"description": "Unavailable or response bound exceeded; no empty page is substituted"},
		},
	}
	paths["/api/v1/mdm/declarations/{declarationId}/assignments"] = map[string]any{"get": operation}
}
