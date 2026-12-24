package httpapi

import adminapi "github.com/m7kni/brewmdm-control-plane/api"

func addVettedCommandOpenAPI(document map[string]any, _ *VettedCommandRoutesConfig) {
	libraryLimits, err := adminapi.LibraryAssignmentLimitsV1()
	if err != nil {
		panic(err)
	}
	paths := make(map[string]any)
	paths["/api/v1/vetted-commands"] = map[string]any{"get": map[string]any{"summary": "List saved compliance checks and their two most recent runs", "responses": map[string]any{"200": map[string]any{"description": "OK"}, "403": map[string]any{"description": "Forbidden"}}}, "post": map[string]any{"summary": "Save a check using the closed read-only command vocabulary", "responses": map[string]any{"201": map[string]any{"description": "Created"}, "400": map[string]any{"description": "Bad Request"}, "403": map[string]any{"description": "Forbidden"}}}}
	paths["/api/v1/vetted-commands/{checkId}/runs"] = withUUIDPath(map[string]any{"post": map[string]any{"summary": "Run a saved check through the existing containment coordinator and record an on-demand receipt", "responses": map[string]any{"201": map[string]any{"description": "Created. leftOut names each Mac that was left out, with the reason"}, "400": map[string]any{"description": "Invalid command targets"}, "409": map[string]any{"description": "The target state changed, a device cannot run the command, or the server lost the policy signing key for every selected Mac (policy-key-lost)."}, "403": map[string]any{"description": "Forbidden"}}}}, "checkId")
	paths["/api/v1/vetted-commands/{checkId}/groups"] = withUUIDPath(map[string]any{"put": map[string]any{"summary": "Replace the groups a saved check is assigned to, each frozen at its current revision", "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"groupIds"}, "properties": map[string]any{"groupIds": map[string]any{"type": "array", "maxItems": libraryLimits.SavedCheckGroups, "uniqueItems": true, "items": map[string]any{"type": "string", "format": "uuid"}}}}}}}, "responses": map[string]any{"200": map[string]any{"description": "Assigned groups"}, "400": map[string]any{"description": "Bad Request"}, "403": map[string]any{"description": "Forbidden"}}}}, "checkId")
	paths["/api/v1/vetted-commands/{checkId}/schedules/{scheduleId}"] = withUUIDPath(map[string]any{"post": map[string]any{"summary": "Associate an existing operation window which materializes a distinguishable scheduled saved-check receipt", "responses": map[string]any{"204": map[string]any{"description": "Associated"}, "400": map[string]any{"description": "Bad Request"}, "403": map[string]any{"description": "Forbidden"}}}}, "checkId", "scheduleId")
	addBrowserSessionPaths(document, paths)
}
