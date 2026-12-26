package httpapi

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func layerRejectionReasonOpenAPI() map[string]any {
	return map[string]any{
		"type":        "string",
		"enum":        []string{profiles.ProfileUUIDReusedCause, profiles.ProfileInvalidForTargetCause, profiles.InteractiveProfileOverlapCause},
		"description": "The current assignment revision would reuse a delivered profile UUID for different bytes, failed validation for the target device, or could overlap an interactive offer on the device.",
	}
}

func groupLayerPriorityOpenAPI(limits adminapi.CohortLimits) map[string]any {
	return map[string]any{"type": "integer", "minimum": limits.GroupLayerPriorityMinimum, "maximum": limits.GroupLayerPriorityMaximum}
}

// addMDMLayerOpenAPI describes only routes mounted by MountMDMLayerRoutes.
func addMDMLayerOpenAPI(document map[string]any) {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return
	}
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	str := map[string]any{"type": "string"}
	id := map[string]any{"type": "string", "format": "uuid"}
	integer := map[string]any{"type": "integer"}
	platform := map[string]any{"type": "string", "enum": []string{"macos", "ios", "tvos", "watchos", "visionos"}}
	additionalNativePlatforms := map[string]any{"type": "string", "enum": []string{"tvos", "watchos", "visionos"}}
	groupIDs := map[string]any{"type": "array", "items": id, "uniqueItems": true, "maxItems": limits.Rules}
	priority := groupLayerPriorityOpenAPI(limits)
	nullablePriority := groupLayerPriorityOpenAPI(limits)
	nullablePriority["type"] = []string{"integer", "null"}
	selector := map[string]any{"oneOf": []map[string]any{
		closedOpenAPIObject([]string{"kind", "enrolmentId"}, map[string]any{"kind": map[string]any{"const": "device"}, "enrolmentId": id}),
		closedOpenAPIObject([]string{"kind", "groupId"}, map[string]any{"kind": map[string]any{"const": "group"}, "groupId": id}),
		closedOpenAPIObject([]string{"kind"}, map[string]any{"kind": map[string]any{"const": "all-devices"}, "platform": map[string]any{"const": "macos"}}),
		closedOpenAPIObject([]string{"kind", "platform"}, map[string]any{"kind": map[string]any{"const": "all-devices"}, "platform": map[string]any{"const": "ios"}, "excludeGroupIds": groupIDs}),
		// Native declarations only: additional platforms, or exclusions on macOS or across platforms.
		closedOpenAPIObject([]string{"kind", "platform", "excludeGroupIds"}, map[string]any{"kind": map[string]any{"const": "all-devices"}, "platform": map[string]any{"const": "macos"}, "excludeGroupIds": groupIDs}),
		closedOpenAPIObject([]string{"kind", "excludeGroupIds"}, map[string]any{"kind": map[string]any{"const": "all-devices"}, "excludeGroupIds": groupIDs}),
		closedOpenAPIObject([]string{"kind", "platform"}, map[string]any{"kind": map[string]any{"const": "all-devices"}, "platform": additionalNativePlatforms, "excludeGroupIds": groupIDs}),
	}}
	profile := closedOpenAPIObject([]string{}, map[string]any{"rawBase64": map[string]any{"type": "string", "contentEncoding": "base64"}, "pppcDocumentId": id})
	absent := map[string]any{"type": "array", "items": str}
	reviseClaim := closedOpenAPIObject([]string{}, map[string]any{"profile": profile, "absentKeys": absent, "libraryProfileId": id})
	createClaim := closedOpenAPIObject([]string{}, map[string]any{"profile": profile, "absentKeys": absent, "libraryProfileId": id, "declarationId": id})
	authoringKind := map[string]any{"type": "string", "enum": []string{"profile", "native-declaration"}, "description": "native-declaration takes only an all-devices selector, whose platform is optional and whose excludeGroupIds apply to any platform, and a claim of exactly declarationId."}
	createRequest := closedOpenAPIObject([]string{"authoringKind", "selector", "displayName", "claim"}, map[string]any{"authoringKind": authoringKind, "selector": selector, "displayName": str, "claim": createClaim})
	createRequest["if"] = map[string]any{"properties": map[string]any{"authoringKind": map[string]any{"const": "profile"}}}
	createRequest["then"] = map[string]any{"properties": map[string]any{"selector": map[string]any{"properties": map[string]any{"platform": map[string]any{"enum": []string{"macos", "ios"}}}}}}
	schemas["MDMLayerCreateRequest"] = createRequest
	schemas["MDMLayerGroupPreviewRequest"] = closedOpenAPIObject([]string{"libraryProfileId", "groupId"}, map[string]any{"libraryProfileId": id, "groupId": id})
	schemas["MDMLayerGroupPreview"] = closedOpenAPIObject([]string{"macos", "iphone", "ipad", "ineligible", "unlinked"}, map[string]any{"macos": integer, "iphone": integer, "ipad": integer, "ineligible": integer, "unlinked": integer})
	schemas["MDMLayerMobilePreviewRequest"] = closedOpenAPIObject([]string{"libraryProfileId"}, map[string]any{"libraryProfileId": id, "excludeGroupIds": groupIDs})
	schemas["MDMLayerMobilePreview"] = closedOpenAPIObject([]string{"eligible", "excluded"}, map[string]any{"eligible": integer, "excluded": integer})
	revisionRequest := closedOpenAPIObject([]string{}, map[string]any{"state": str, "claim": reviseClaim, "expectedRevision": map[string]any{
		"type": "integer", "format": "int64", "minimum": 1, "description": "The current revision read from an individual group library assignment. Supply it for a checked retraction or a checked move to another library revision.",
	}})
	revisionRequest["dependentSchemas"] = map[string]any{"expectedRevision": map[string]any{"oneOf": []map[string]any{
		{"required": []string{"state"}, "properties": map[string]any{"state": map[string]any{"const": "retracted"}}, "not": map[string]any{"required": []string{"claim"}}},
		{"required": []string{"claim"}, "properties": map[string]any{"state": map[string]any{"const": "claim"}, "claim": map[string]any{"required": []string{"libraryProfileId"}, "maxProperties": 1}}},
	}}}
	schemas["MDMLayerRevisionRequest"] = revisionRequest
	schemas["MDMLayerPriorityRequest"] = closedOpenAPIObject([]string{"priority"}, map[string]any{"priority": priority, "expectedPriorityRevision": map[string]any{
		"type": "integer", "format": "int64", "minimum": 0, "description": "The priorityRevision from the group layer priority read, or 0 for a group that has none. When supplied, the write is refused unless the group is still at that revision.",
	}})
	schemas["MDMLayerResolutionRequest"] = closedOpenAPIObject([]string{"agentDeviceId"}, map[string]any{
		"agentDeviceId":         map[string]any{"type": []string{"string", "null"}, "format": "uuid", "description": "Choose a matching agent, or send null to remove the link."},
		"expectedAgentDeviceId": map[string]any{"type": []string{"string", "null"}, "format": "uuid", "description": "When reviewing a suggestion, send its agent ID or null for a conflict. A changed link returns 409."},
	})
	linkRecord := func(agent bool) map[string]any {
		keys := []string{"serialNumber", "modelIdentifier", "osVersion", "lastContactAt", "enrolledAt"}
		properties := map[string]any{
			"serialNumber": str, "modelIdentifier": str, "osVersion": str,
			"lastContactAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
			"enrolledAt":    map[string]any{"type": "string", "format": "date-time"},
		}
		if agent {
			keys = append(keys, "deviceId", "name", "lastReportAt")
			properties["lastReportAt"] = map[string]any{"type": "string", "format": "date-time"}
			properties["deviceId"], properties["name"] = id, str
		}
		return closedOpenAPIObject(keys, properties)
	}
	schemas["MDMLinkSuggestions"] = closedOpenAPIObject([]string{"items"}, map[string]any{
		"nextCursor": str,
		"items": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"enrolmentId", "deviceChannelId", "status", "enrolment", "agents"}, map[string]any{
			"enrolmentId":     id,
			"deviceChannelId": str, "status": map[string]any{"type": "string", "enum": []string{"high", "conflict"}},
			"enrolment": linkRecord(false), "agents": map[string]any{"type": "array", "minItems": 1, "items": linkRecord(true)},
		})},
	})
	schemas["MDMLayerComposerRequest"] = closedOpenAPIObject([]string{"paused"}, map[string]any{"paused": map[string]any{"type": "boolean"}, "reason": str})
	schemas["MDMLayerRevisionReceipt"] = closedOpenAPIObject([]string{"assignmentId", "revision", "state"}, map[string]any{"assignmentId": id, "revision": integer, "state": str})
	schemas["MDMLayerAssignmentDetail"] = closedOpenAPIObject([]string{"assignmentId", "selectorKind", "displayName", "currentRevision", "revisions"}, map[string]any{"assignmentId": id, "authoringKind": map[string]any{"type": "string", "enum": []string{"profile", "native-declaration"}}, "selectorKind": str, "displayName": str, "enrolmentId": id, "groupId": id, "platform": platform, "excludeGroupIds": groupIDs, "currentRevision": integer, "revisions": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"revision", "state", "createdAt"}, map[string]any{"revision": integer, "state": str, "profileId": id, "declarationRevisionId": id, "absentKeys": map[string]any{"type": "array", "items": str}, "createdAt": map[string]any{"type": "string", "format": "date-time"}})}})
	memberState := closedOpenAPIObject([]string{"enrolmentId", "deviceName", "membership", "state", "selectedRoute", "updatedAt"}, map[string]any{"enrolmentId": id, "deviceName": map[string]any{"type": []string{"string", "null"}}, "membership": map[string]any{"type": "string", "enum": []string{"member", "removed"}}, "state": map[string]any{"type": "string", "description": "Rejected means the current assignment revision was refused for this member, with no selected route or failed command."}, "selectedRoute": map[string]any{"type": []string{"string", "null"}}, "updatedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"}, "issue": profileDeliveryIssueOpenAPI(), "rejectionReason": layerRejectionReasonOpenAPI()})
	schemas["MDMLayerAssignmentMembers"] = closedOpenAPIObject([]string{"assignmentId", "items", "nextCursor"}, map[string]any{"assignmentId": id, "items": map[string]any{"type": "array", "items": memberState}, "nextCursor": map[string]any{"type": []string{"string", "null"}}})
	schemas["MDMLayerGroupAssignmentPage"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{"items": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"assignmentId", "groupId", "groupName", "displayName", "currentRevision", "published", "ownership"}, map[string]any{"assignmentId": id, "groupId": id, "groupName": str, "displayName": str, "currentRevision": integer, "profileId": id, "published": map[string]any{"type": "boolean", "description": "Whether this layer can only be changed through its group publication"}, "ownership": nullableCodeOwnershipSchema()})}, "nextCursor": map[string]any{"type": []string{"string", "null"}}})
	schemas["MDMLayerPriorityRevision"] = closedOpenAPIObject([]string{"groupId", "priority", "priorityRevision"}, map[string]any{"groupId": id, "priority": priority, "priorityRevision": integer})
	schemas["MDMLayerGroupPriority"] = closedOpenAPIObject([]string{"groupId", "priority", "priorityRevision", "setInGit"}, map[string]any{"groupId": id, "setInGit": map[string]any{"type": "boolean", "description": "Git sets this priority, so a write here is refused with code-owned until the group's Git ownership is suspended."}, "priority": nullablePriority, "priorityRevision": map[string]any{"type": "integer", "format": "int64", "minimum": 0}})
	schemas["MDMLayerCorrelation"] = closedOpenAPIObject([]string{"status", "confidence", "evidence", "evaluatedAt"}, map[string]any{"status": str, "confidence": str, "evidence": closedOpenAPIObject([]string{"basis", "tuple"}, map[string]any{"basis": str, "tuple": str}), "evaluatedAt": map[string]any{"type": "string", "format": "date-time"}})
	schemas["MDMLayerComposerControl"] = closedOpenAPIObject([]string{"paused", "changedAt"}, map[string]any{"paused": map[string]any{"type": "boolean"}, "reason": str, "changedAt": map[string]any{"type": "string", "format": "date-time"}})
	parameter := func(name string) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "schema": str}
	}
	operation := func(operationID, summary, success, schema string, requestSchema string, pathParam string, mutation bool) map[string]any {
		result := map[string]any{"operationId": operationID, "summary": summary, "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "responses": map[string]any{success: pppcJSONResponse(summary, schema)}}
		params := []any{map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": str}, map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}}
		if pathParam != "" {
			params = append(params, parameter(pathParam))
		}
		if mutation {
			params = append(params, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}}, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()})
			result["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + requestSchema}}}}
		}
		result["parameters"] = params
		errors := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"}
		if mutation {
			errors["422"] = "invalid-layer-request"
		}
		describeMDMRouteFailures(result, errors)
		if mutation {
			// The create handler rejects unsupported authoring kinds before
			// authorization; all other layer validation returns invalid-layer-request.
			code := map[string]any{"const": "invalid-layer-request"}
			if operationID == "createMDMLayerAssignment" {
				code = map[string]any{"type": "string", "enum": []string{"invalid-layer-request", "invalid-layer-claim"}}
			}
			result["responses"].(map[string]any)["422"].(map[string]any)["content"].(map[string]any)["application/json"] = map[string]any{"schema": closedOpenAPIObject(
				[]string{"error", "cause", "retryable", "requestId"}, map[string]any{
					"error": code, "cause": str, "retryable": map[string]any{"type": "boolean"}, "requestId": str,
				},
			)}
		}
		return result
	}
	groupList := operation("listMDMLayerGroupAssignments", "Page the standing group profile assignments", "200", "MDMLayerGroupAssignmentPage", "", "", false)
	groupList["parameters"] = append(groupList["parameters"].([]any),
		map[string]any{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string", "maxLength": 128}},
		map[string]any{"name": "assignmentId", "in": "query", "required": false, "schema": id, "description": "Return only this active assignment, if visible. Cannot be combined with cursor."})
	const rawProfileAuthority = "A rawBase64 claim for a recognised settings-form profile or an unmodified benchmark shipped by BrewMDM uses operations.create, subject to the assignment's target and profile edit checks. A rawBase64 claim for a custom profile requires a fleet-wide Owner or Admin holding operations.create and software.manage (never a delegated custom role). The same custom-profile authority is required if the latest stored profile under the settings-form profile's identifier is custom."
	create := operation("createMDMLayerAssignment", "Create a layer assignment", "201", "MDMLayerRevisionReceipt", "MDMLayerCreateRequest", "", true)
	create["description"] = rawProfileAuthority + " A claim that names a stored profile does not import a file. An explicit all-devices profile selector reaches eligible current and future device enrolments, optionally limited to macOS or iOS (including iPadOS). An iOS selector can exclude existing device groups whose current members do not receive this assignment. Device overrides still take precedence. It is not a cohort. For a group selector, claim.libraryProfileId pins exactly one existing library revision by its profile UUID. The group must be static and have a layer priority. This form needs operations.create and fleet.read, takes no other claim fields, and never follows newer library revisions. An exact retry with the same Idempotency-Key returns the original receipt. A standing all-devices library reference has its existing follow-up behaviour. With authoringKind native-declaration, a declarationId assigns a saved native declaration to eligible device enrolments, optionally limited to macOS, iOS (including iPadOS), tvOS, watchOS or visionOS, less the current members of excluded groups. It does not include User Enrollment. It follows the declaration's current revision, and device and group assignments of the same declaration take precedence. Each enrolment receives it at its next manifest evaluation, at the latest within the next maintenance sweep, which also tells the device to synchronise. Retract it with a revision of state retracted; it accepts no other revision."
	create["responses"].(map[string]any)["409"].(map[string]any)["description"] = "Conflict (invalid-state). An existing group without a layer priority returns cause group-priority-unset. A raw opaque claim for a device or group can return cause profile-uuid-reused if a target has already materialised the same UUID with different bytes."
	paths["/api/v1/mdm/layer-assignments"] = map[string]any{"post": create, "get": groupList}
	groupPreview := operation("previewMDMLayerGroupProfile", "Preview a stored profile revision for a static group", "200", "MDMLayerGroupPreview", "MDMLayerGroupPreviewRequest", "", true)
	groupPreview["description"] = "Count currently eligible Macs, iPhones and iPads, ineligible enrolments and members without a verified MDM link. This requires operations.create, fleet.read and device-groups.read. The preview makes no assignment. Group priority, individual settings and later membership changes can affect delivery."
	paths["/api/v1/mdm/layer-assignments/group-preview"] = map[string]any{"post": groupPreview}
	preview := operation("previewMDMLayerStandingMobile", "Preview eligible iPhone and iPad targets", "200", "MDMLayerMobilePreview", "MDMLayerMobilePreviewRequest", "", true)
	preview["description"] = "Read-only. Requires operations.create and fleet.read, plus device-groups.read if exclusions are supplied. Eligible is the current eligible count after exclusions; excluded counts otherwise eligible enrolments in a selected group. Both are targeting evidence, not a frozen publication, precedence check or proof of delivery."
	paths["/api/v1/mdm/layer-assignments/mobile-preview"] = map[string]any{"post": preview}
	revise := operation("reviseMDMLayerAssignment", "Revise a layer assignment", "202", "MDMLayerRevisionReceipt", "MDMLayerRevisionRequest", "assignmentId", true)
	revise["description"] = "Revise an ordinary layer assignment. " + rawProfileAuthority + " A native-declaration all-devices assignment accepts only state retracted. A group-published layer cannot be revised directly: a 409 directs the caller to the owning publication. A raw opaque claim for a device or group can return 409 with cause profile-uuid-reused if a target has already materialised the same UUID with different bytes. A libraryProfileId re-pins a standing all-devices selector to another immutable library revision and needs fleet.read; it replaces all other claim fields. On that selector the pin is a floor: the selector also serves later revisions of the file, so pinning an earlier revision does not roll back. To roll back, upload a new revision. An individual group library assignment takes two checked revisions, each with expectedRevision from the assignment read. To move it to another library revision in place, send only claim.libraryProfileId and expectedRevision. The assignment keeps its UUID, the group must still be static, and the new pin is exact: it never follows newer library revisions. To retract it, send only state retracted and expectedRevision. The same checked retraction also works for other active, ordinary group profile claims. The server checks the current revision inside the write transaction. An exact retry with the same Idempotency-Key returns the original receipt; a stale new request returns 409 with cause stale-assignment-revision. A group library claim without expectedRevision is refused, and so is a new pin on a retracted assignment. Neither revision deletes the group, a library revision or a sibling assignment."
	addCodeOwnedConflict(revise)
	revise["responses"].(map[string]any)["409"].(map[string]any)["description"] = "State conflict, or an assignment owned by Git, which contains exactly error, resourceKey and sourceRevision until its ownership is suspended. State conflicts include stale-assignment-revision when a checked retraction or library pin no longer matches the current revision, and profile-uuid-reused when a current group member has already materialised the new library revision's profile UUID with different bytes."
	paths["/api/v1/mdm/layer-assignments/{assignmentId}/revisions"] = map[string]any{"post": revise}
	members := operation("listMDMLayerAssignmentMembers", "Page the current and removed members of a group layer assignment with their latest delivery state", "200", "MDMLayerAssignmentMembers", "", "assignmentId", false)
	members["parameters"] = append(members["parameters"].([]any), map[string]any{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string", "maxLength": 128}})
	paths["/api/v1/mdm/layer-assignments/{assignmentId}/members"] = map[string]any{"get": members}
	paths["/api/v1/mdm/layer-assignments/{assignmentId}"] = map[string]any{"get": operation("readMDMLayerAssignment", "Read a layer assignment", "200", "MDMLayerAssignmentDetail", "", "assignmentId", false)}
	setPriority := operation("setMDMLayerGroupPriority", "Set group layer priority", "200", "MDMLayerPriorityRevision", "MDMLayerPriorityRequest", "groupId", true)
	setPriority["description"] = "Set the layer priority of one device group. With expectedPriorityRevision the server compares the group's current priority revision inside the write transaction: 0 expects a group with no priority. An exact retry with the same Idempotency-Key returns the original receipt; a stale new request returns 409 with cause stale-priority-revision and changes nothing. Without expectedPriorityRevision the write is unconditional."
	addCodeOwnedConflict(setPriority)
	setPriority["responses"].(map[string]any)["409"].(map[string]any)["description"] = "State conflict, or a priority set in Git, which contains exactly error, resourceKey and sourceRevision until the group's Git ownership is suspended. State conflicts include stale-priority-revision when expectedPriorityRevision is no longer the group's priority revision."
	readPriority := operation("readMDMLayerGroupPriority", "Read group layer priority", "200", "MDMLayerGroupPriority", "", "groupId", false)
	readPriority["description"] = "Read the current layer priority of one device group by its UUID. A group that has no priority returns priority null and priorityRevision 0. setInGit is true while Git sets the priority, which makes it read-only here. A group that does not exist returns 404. The read changes nothing."
	paths["/api/v1/mdm/device-groups/{groupId}/layer-priority"] = map[string]any{"get": readPriority, "put": setPriority}
	if display, err := adminapi.LimitsV1(); err == nil && fleetRouteBoundsErr == nil {
		name := map[string]any{"type": "string", "minLength": 1, "maxLength": display.DeviceGroupNameUTF8Bytes}
		key := map[string]any{"type": "string", "minLength": 1, "maxLength": fleetRouteBounds.ResourceKeyASCIIBytes, "pattern": "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"}
		schemas["MDMLayerPriorityBackupRestoreRequest"] = closedOpenAPIObject([]string{"apiVersion", "kind", "key", "desiredState", "spec"}, map[string]any{
			"apiVersion": map[string]any{"const": fleetconfig.APIVersion}, "kind": map[string]any{"const": "MDMLayerPriority"},
			"key": key, "desiredState": map[string]any{"const": "present"}, "spec": fleetLayerPrioritySpec(name, key, priority),
		})
		schemas["MDMLayerPriorityBackupReceipt"] = closedOpenAPIObject([]string{"groupId", "priority", "priorityRevision", "state"}, map[string]any{
			"groupId": id, "priority": priority, "priorityRevision": integer, "state": map[string]any{"const": "evaluation_pending"},
		})
		restore := operation("restoreMDMLayerGroupPriority", "Restore an initial group layer priority from a fleet export", "202", "MDMLayerPriorityBackupReceipt", "MDMLayerPriorityBackupRestoreRequest", "groupId", true)
		restore["description"] = "Send one MDMLayerPriority resource file, not the fleet root. The path group is the destination; the resource's source group is not resolved. Requires operations.create. A 202 records a priority revision and queues evaluation, not device delivery. Read the affected enrolment configuration for its evaluated selection or conflict."
		addCodeOwnedConflict(restore)
		responses := restore["responses"].(map[string]any)
		responses["409"].(map[string]any)["description"] = "Conflict (invalid-state). A group with an existing priority returns cause group-priority-already-set. Reusing the key with different details also conflicts. A priority set in Git returns exactly error, resourceKey and sourceRevision."
		delete(responses, "422")
		paths[mdmLayerPriorityBackupRestorePath] = map[string]any{"post": restore}
	}
	suggestions := operation("listMDMDeviceLinkSuggestions", "Page suggested Mac links and all their matching agents", "200", "MDMLinkSuggestions", "", "", false)
	suggestions["description"] = "Supply at most one of deviceId, enrolmentId or cursor. Without a record ID, follow nextCursor until absent. A page can have no remaining matches and still have a next page."
	suggestions["parameters"] = append(suggestions["parameters"].([]any),
		map[string]any{"name": "deviceId", "in": "query", "required": false, "schema": id},
		map[string]any{"name": "enrolmentId", "in": "query", "required": false, "schema": id},
		map[string]any{"name": "cursor", "in": "query", "required": false, "schema": str})
	paths["/api/v1/mdm/device-correlations/suggestions"] = map[string]any{"get": suggestions}
	paths["/api/v1/mdm/device-correlations/{deviceChannelId}/resolutions"] = map[string]any{"post": operation("resolveMDMLayerDeviceCorrelation", "Resolve device correlation", "200", "MDMLayerCorrelation", "MDMLayerResolutionRequest", "deviceChannelId", true)}
	paths["/api/v1/mdm/layering/composer"] = map[string]any{"put": operation("setMDMLayerComposer", "Set layer composer pause", "200", "MDMLayerComposerControl", "MDMLayerComposerRequest", "", true), "get": operation("getMDMLayerComposer", "Read layer composer pause", "200", "MDMLayerComposerControl", "", "", false)}
}
