package httpapi

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
)

func addAppConfigurationOpenAPI(document map[string]any) {
	_, schemas := openAPIComponents(document)
	bundle := map[string]any{"type": "string", "pattern": `^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`, "maxLength": appobservation.AppObservationReceiptsV1BundleIdentifierUtf8Bytes}
	schemas["AppConfigurationRevision"] = closedOpenAPIObject([]string{"bundleIdentifier", "revision", "createdAt"}, map[string]any{"bundleIdentifier": bundle, "revision": map[string]any{"type": "integer", "minimum": 1}, "createdAt": map[string]any{"type": "string", "format": "date-time"}})
	reference := map[string]any{"$ref": "#/components/schemas/AppConfigurationRevision"}
	page := closedOpenAPIObject([]string{"configurations"}, map[string]any{"configurations": map[string]any{"type": "array", "items": reference}, "next": bundle})
	request := closedOpenAPIObject([]string{"bundleIdentifier", "expectedRevision", "plist"}, map[string]any{
		"bundleIdentifier": bundle, "expectedRevision": map[string]any{"type": "integer", "minimum": 0},
		"plist": map[string]any{"type": "string", "writeOnly": true, "minLength": 1, "maxLength": adminapi.MustMDMSettingsLimitsV1().ProfileUploadBytes, "description": "Apple XML dictionary or plist containing a dictionary. The byte limit also applies to the normalised XML."},
	})
	id := map[string]any{"type": "string", "format": "uuid"}
	kind := map[string]any{"type": "string", "enum": []string{"group", "enrolment"}}
	assignmentProperties := map[string]any{"targetKind": kind, "targetId": id, "assigned": map[string]any{"type": "boolean"}}
	assignment := closedOpenAPIObject([]string{"bundleIdentifier", "targetKind", "targetId", "assigned"}, map[string]any{
		"bundleIdentifier": bundle, "targetKind": kind, "targetId": id, "assigned": assignmentProperties["assigned"],
	})
	assignmentProperties["id"] = id
	assignmentReceipt := closedOpenAPIObject([]string{"id", "targetKind", "targetId", "assigned"}, assignmentProperties)
	revisionOrNull := map[string]any{"type": []string{"integer", "null"}, "minimum": 1}
	target := closedOpenAPIObject([]string{"id", "targetId", "targetKind", "label", "state", "deliveryChannel", "desiredRevision", "acknowledgedRevision"}, map[string]any{
		"id": id, "targetId": id, "targetKind": kind, "label": map[string]any{"type": "string"},
		"deliveryChannel": map[string]any{
			"type": []string{"string", "null"}, "enum": []any{"imperative", "declarative", nil},
			"description": "Device delivery route. Null outside the deliveries view. Declarative ownership can prevent Settings delivery even when no supported declarative configuration route is available (ddm-conflict).",
		},
		"state": map[string]any{
			"type": "string", "enum": []string{"assigned", "selectable", "ddm-conflict", "pending", "published", "queued", "in_flight", "acknowledged", "cleared", "variable-unresolved", "parked", "failed", "cancelled", "unassigned", "ineligible"},
			"description": "Published means the current declarative configuration appears in the server manifest; it does not prove installation or application. Pending means the desired declarative change is not yet published and no reason is recorded. Variable-unresolved is an explicit Settings park reason.",
		},
		"desiredRevision": revisionOrNull, "acknowledgedRevision": revisionOrNull,
	})
	targetPage := closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": target}, "next": id})
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	// Agent discovery marks the browser headers conditional on cookie auth.
	headers := func() []map[string]any {
		return append(browserReadHeaderParameters(), map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie. Omit browser headers and cookies for bearer requests."})
	}
	get := map[string]any{
		"summary": "List app configurations or read assignment and delivery metadata (operations.create)", "security": security,
		"parameters": append(headers(),
			map[string]any{"name": "after", "in": "query", "schema": bundle, "description": "Revision-list cursor. Omit for a bundle-scoped view."},
			map[string]any{"name": "bundleIdentifier", "in": "query", "schema": bundle, "description": "Selects a bundle-scoped view. Omit to list revisions."},
			map[string]any{"name": "view", "in": "query", "schema": map[string]any{"type": "string", "enum": []string{"assignments", "deliveries", "groups", "enrolments"}}, "description": "Requires bundleIdentifier. Defaults to deliveries."},
			map[string]any{"name": "afterId", "in": "query", "schema": id, "description": "Cursor for the selected bundle-scoped view."}),
		"responses": map[string]any{"200": map[string]any{"description": "Metadata only. Pass next as after for the revision list, or as afterId for a bundle-scoped view.", "content": removalOpenAPIContent(map[string]any{"oneOf": []any{page, targetPage}})}},
	}
	post := map[string]any{
		"summary": "Save or assign a write-only app configuration (operations.create)", "security": security,
		"description": "Use expectedRevision zero to create, otherwise the current revision. A stale revision returns 409. Saving advances existing assignments to the new revision. Assignment edits change one target's coverage, not acknowledgement. Direct assignments refuse ineligible targets and declaratively managed targets without a supported managed install.",
		"parameters":  append(headers(), map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Must match the console origin."}),
		"requestBody": map[string]any{"required": true, "content": removalOpenAPIContent(map[string]any{"oneOf": []any{request, assignment}})},
		"responses":   map[string]any{"200": map[string]any{"description": "New immutable revision or recorded assignment edit", "content": removalOpenAPIContent(map[string]any{"oneOf": []any{reference, assignmentReceipt}})}},
	}
	addOpenAPIErrorSchemas(get, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	addOpenAPIErrorSchemas(post, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
	document["paths"].(map[string]any)[appsConfigurationsPath] = map[string]any{"get": get, "post": post}
}
