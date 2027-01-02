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
	current := closedOpenAPIObject([]string{"enrolmentId", "deviceName", "state"}, map[string]any{
		"enrolmentId": identifier, "deviceName": nullable(text), "state": map[string]any{"type": "string", "enum": []string{"pending", "failed", "deployed", "withdrawing"}},
	})
	page := closedOpenAPIObject([]string{"profileId", "profileIdentifier", "readAt", "items", "nextCursor"}, map[string]any{
		"profileId": identifier, "profileIdentifier": text, "readAt": timestamp,
		"items":      map[string]any{"type": "array", "maxItems": limits.PageItems, "items": map[string]any{"oneOf": []map[string]any{item, current}}},
		"nextCursor": nullable(cursor),
	})
	operation := map[string]any{
		"summary":     "Read current profile targets or historical deliveries",
		"description": "Requires operations.read. Omit state for the latest delivery of any revision of this profile identifier to each enrolment. Requested, dispatched and reported times are independent. Specify state to read the configuration library workflow for the current profile record, including intended enrolments without a receipt. This also requires fleet.read on the same assignment. Use all to include pending removals (withdrawing) alongside deployed, pending and failed assignments. An earlier or compiled revision can be the intended version. Neither view proves current installation. Both page in ascending enrolment UUID order. Repeat the filter with nextCursor until null. Each page is a fresh read. Unknown profiles return 404. No profile payload or raw result is returned.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "profileId", "in": "path", "required": true, "schema": identifier},
			{"name": "state", "in": "query", "schema": map[string]any{"type": "string", "enum": []string{"all", "pending", "failed", "deployed", "withdrawing"}}, "description": "Select current targets instead of receipts. Requires fleet.read and operations.read together."},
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
