package httpapi

import adminapi "github.com/m7kni/brewmdm-control-plane/api"

// addMDMProfileTargetsOpenAPI describes the per-profile targets page. Its page
// size and cursor bound come from api/admin-api-limits.v1.json.
func addMDMProfileTargetsOpenAPI(paths map[string]any, identifier, timestamp, text map[string]any, nullable func(map[string]any) map[string]any) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return
	}
	cursor := map[string]any{"type": "string", "format": "uuid", "maxLength": limits.CursorUTF8Bytes}
	item := closedOpenAPIObject([]string{"enrolmentId", "platform", "modelFamily", "deviceName", "deliveryId", "revisionId", "requestedAt", "queueState", "sentAt", "resultStatus", "resultReceivedAt", "transitionState"}, map[string]any{
		"enrolmentId": identifier, "platform": nullable(text), "modelFamily": nullable(text), "deviceName": nullable(text), "deliveryId": identifier, "revisionId": identifier,
		"requestedAt": timestamp, "queueState": nullable(text), "sentAt": nullable(timestamp),
		"resultStatus": nullable(text), "resultReceivedAt": nullable(timestamp), "transitionState": nullable(text),
	})
	page := closedOpenAPIObject([]string{"profileId", "profileIdentifier", "readAt", "items", "nextCursor"}, map[string]any{
		"profileId": identifier, "profileIdentifier": text, "readAt": timestamp,
		"items":      map[string]any{"type": "array", "maxItems": limits.PageItems, "items": item},
		"nextCursor": nullable(cursor),
	})
	operation := map[string]any{
		"summary":     "Page the enrolments a profile has been delivered to",
		"description": "Requires the existing operations.read capability, reauthorized in the page transaction. Lists one row per enrolment that has a delivery of any revision of the profile's PayloadIdentifier, in ascending enrolment UUID order, pageItems at a time, each with its latest delivery: the revision, the time BrewMDM queued it (requestedAt), the time the queue dispatched it (sentAt), the queue state, and the device's own command result status and time. Each time is null until it has happened and none is inferred from another. The row is the latest receipt, not proof that the profile is currently installed. An unknown profile is a 404. The single optional cursor is the last returned canonical lowercase enrolment UUID, which is nextCursor; a null nextCursor is the last page. Unknown or duplicate query members, a malformed cursor, a body, Content-Type or Idempotency-Key are a 400. The read is value-free: no payload, command body or raw device result. No cross-page snapshot under concurrent delivery changes. The serialized page is bounded by responseBytes.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "profileId", "in": "path", "required": true, "schema": identifier},
			{"name": "cursor", "in": "query", "required": false, "schema": cursor},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"responses": map[string]any{
			"200": map[string]any{"description": "One page of profile targets; no-store", "content": map[string]any{"application/json": map[string]any{"schema": page}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Unknown profile"}, "503": map[string]any{"description": "Unavailable or response bound exceeded; no empty page is substituted"},
		},
	}
	paths["/api/v1/mdm/profile-targets/{profileId}"] = map[string]any{"get": operation}
}
