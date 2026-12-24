package httpapi

import adminapi "github.com/m7kni/brewmdm-control-plane/api"

// addMDMDeclarationDriftOpenAPI describes the fleet declaration-drift verdict
// page. Its page size and cursor bound come from api/admin-api-limits.v1.json.
func addMDMDeclarationDriftOpenAPI(paths map[string]any, identifier, timestamp, text map[string]any, nullable func(map[string]any) map[string]any) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return
	}
	cursor := map[string]any{"type": "string", "format": "uuid", "maxLength": limits.CursorUTF8Bytes}
	item := closedOpenAPIObject([]string{"enrolmentId", "channel", "verdict", "assignedCount", "lastReportAt"}, map[string]any{
		"enrolmentId":   identifier,
		"channel":       map[string]any{"type": "string", "enum": []string{"device", "user"}},
		"verdict":       map[string]any{"type": "string", "enum": []string{"in-sync", "drifting", "unreported", "not-targeted"}, "description": "in-sync: the device's current-generation declaration report matches every declaration sent. drifting: at least one declaration is pending, stale, invalid, inactive or unexpected. unreported: the device has no current-generation declaration report (or its manifest cannot be read); this never reads as in-sync. not-targeted: nothing is assigned and nothing is sent, so there is nothing to drift from."},
		"assignedCount": map[string]any{"type": "integer", "minimum": 0},
		"lastReportAt":  nullable(timestamp),
	})
	page := closedOpenAPIObject([]string{"readAt", "items", "nextCursor"}, map[string]any{
		"readAt":     timestamp,
		"items":      map[string]any{"type": "array", "maxItems": limits.PageItems, "items": item},
		"nextCursor": nullable(cursor),
	})
	paths["/api/v1/mdm/declaration-drift"] = map[string]any{"get": map[string]any{
		"summary":     "Page the declaration-drift verdict of every active macOS enrolment",
		"description": "Requires the existing fleet.read capability (owner, admin, operator and auditor), reauthorized in the page transaction. One verdict per active macOS enrolment (a device channel and a user channel are separate rows), in ascending enrolment UUID order, pageItems at a time, computed in one query from the same drift derivation as the device evidence declarative channel drift (converged reads in-sync). The single optional cursor is the last returned canonical lowercase enrolment UUID, which is nextCursor; a null nextCursor is the last page. Unknown or duplicate query members, a malformed cursor, a body, Content-Type or Idempotency-Key are a 400. The read is value-free: no declaration identifier, token, payload or device name. No cross-page snapshot under concurrent changes. The serialized page is bounded by responseBytes.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "cursor", "in": "query", "required": false, "schema": cursor},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"responses": map[string]any{
			"200": map[string]any{"description": "One bounded page of verdicts; no-store", "content": map[string]any{"application/json": map[string]any{"schema": page}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable; no empty page is substituted"},
		},
	}}
}
