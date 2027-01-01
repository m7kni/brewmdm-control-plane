package httpapi

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
)

func addMDMProfileUploadOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	securitySchemes["AgentCredentialBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	// Upload and list return the same delivery DTO, even without the optional editor.
	addPPPCResponseSchemas(schemas)
	schemas["MDMRawProfileUploadRequest"] = closedOpenAPIObject([]string{"profile"}, map[string]any{
		"enrolmentId":  map[string]any{"type": "string", "format": "uuid", "description": "Omit to save an unassigned library profile. An explicit empty or null value is invalid."},
		"presentation": map[string]any{"type": "string", "enum": []string{"automatic", "interactive"}, "description": "Device targets only. Defaults to automatic. Interactive requires declarative support and offers the profile for optional installation."},
		"visibleName":  map[string]any{"type": "string", "description": "Required only for interactive presentation. Describe the profile to the device user."},
		"profile":      map[string]any{"type": "string", "contentEncoding": "base64", "description": "Unsigned XML configuration profile."},
	})
	schemas["MDMRawProfileRefusal"] = closedOpenAPIObject([]string{"error", "cause", "parameter", "payloadType"}, map[string]any{
		"error":       map[string]any{"const": "invalid-request"},
		"cause":       map[string]any{"const": "invalid-profile"},
		"parameter":   map[string]any{"const": "payloadType"},
		"payloadType": map[string]any{"type": "string", "enum": []string{"com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect", "com.apple.MCX.FileVault2"}},
		"retryable":   map[string]any{"const": false},
		"requestId":   map[string]any{"type": "string"},
	})
	schemas["MDMRawCompiledPPPCRefusal"] = closedOpenAPIObject([]string{"error", "cause", "editor", "retryable", "requestId"}, map[string]any{
		"error":     map[string]any{"const": "invalid-request"},
		"cause":     map[string]any{"const": rawCompiledProfileCause},
		"editor":    map[string]any{"const": mdmPPPCEditorPath, "description": "POST PPPC editor intent using a custom profile identifier. Do not submit the server-compiled identifier."},
		"retryable": map[string]any{"const": false},
		"requestId": map[string]any{"type": "string"},
	})
	schemas["MDMProfileSupervisionRefusal"] = closedOpenAPIObject([]string{"error", "cause", "parameter", "payloadType"}, map[string]any{
		"error":       map[string]any{"const": "invalid-request"},
		"cause":       map[string]any{"enum": []string{"requires-supervision", "requires-known-supervision"}, "description": "requires-supervision means the target is explicitly unsupervised for a key or payload the generated Apple schema marks supervised-only; requires-known-supervision means the supervision evidence is unknown."},
		"parameter":   map[string]any{"type": "string", "description": "The refused key, or the payload type when the whole payload is supervised-only."},
		"payloadType": map[string]any{"type": "string", "description": "The configuration profile payload type that carries the refused key."},
		"retryable":   map[string]any{"const": false},
		"requestId":   map[string]any{"type": "string"},
	})
	schemas["MDMProfileKeyRefusal"] = closedOpenAPIObject([]string{"error", "cause", "parameter", "payloadType"}, map[string]any{
		"error":       map[string]any{"const": "invalid-request"},
		"cause":       map[string]any{"enum": []string{"unavailable-on-platform", "removed-at-os", "unknown-key"}, "description": "unavailable-on-platform means Apple's schema offers the key or payload type on no version of the target's platform; removed-at-os means it was removed at or before the target's OS version; unknown-key means the key is not defined by Apple's schema for that payload type."},
		"parameter":   map[string]any{"type": "string", "description": "The refused key path (dotted for a nested key), or the payload type when the whole payload is refused."},
		"payloadType": map[string]any{"type": "string", "description": "The configuration profile payload type that carries the refused key."},
		"replacement": map[string]any{"type": "string", "description": "Present only for removed-at-os when the generated Apple metadata names the declaration type that replaces the key or payload."},
		"retryable":   map[string]any{"const": false},
		"requestId":   map[string]any{"type": "string"},
	})
	schemas["MDMProfilePayloadEnabledRefusal"] = closedOpenAPIObject([]string{"error", "cause", "parameter"}, map[string]any{
		"error":       map[string]any{"const": "invalid-request"},
		"cause":       map[string]any{"const": payloadEnabledCause, "description": "The file sets PayloadEnabled to something other than true. Apple's schema does not define the key, so a device could still apply the settings. Remove the key, or remove the settings."},
		"parameter":   map[string]any{"const": "PayloadEnabled"},
		"payloadType": map[string]any{"type": "string", "description": "The Apple payload type that carries the key. Absent for the profile's own key and for a type outside Apple's schema."},
		"retryable":   map[string]any{"const": false},
		"requestId":   map[string]any{"type": "string"},
	})
	schemas["MDMReservedPatcherDomainRefusal"] = closedOpenAPIObject([]string{"error", "cause", "parameter", "domain", "guidance"}, map[string]any{
		"error":     map[string]any{"const": "invalid-request"},
		"cause":     map[string]any{"const": reservedPatcherDomainCause, "description": "The settings belong to a patcher domain that only the server's own patcher settings may write."},
		"parameter": map[string]any{"enum": []string{"PayloadType", "PayloadContent", "domain"}, "description": "Where the domain is: a payload's type, the content of a com.apple.ManagedClient.preferences payload, or the domain field of a custom preference."},
		"domain":    map[string]any{"enum": []string{custompref.AppAutoPatchDomain, custompref.PatcherPreferenceDomain}, "description": "The reserved domain. A label layer below it is named by the same value."},
		"guidance":  map[string]any{"const": reservedPatcherDomainGuidance},
		"retryable": map[string]any{"const": false},
		"requestId": map[string]any{"type": "string"},
	})
	schemas["MDMProfileLibraryImport"] = closedOpenAPIObject([]string{"profileId"}, map[string]any{
		"profileId": map[string]any{"type": "string", "format": "uuid"},
	})
	const signedCause = "unsigned profiles only: MDM delivery does not use the signature"
	schemas["MDMSignedProfileRefusal"] = closedOpenAPIObject([]string{"error", "cause"}, map[string]any{
		"error": map[string]any{"const": "invalid-request"}, "cause": map[string]any{"const": signedCause},
		"retryable": map[string]any{"const": false}, "requestId": map[string]any{"type": "string"},
	})
	shared := closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"error": map[string]any{"type": "string"}, "cause": map[string]any{"type": "string"},
		"retryable": map[string]any{"type": "boolean"}, "requestId": map[string]any{"type": "string"},
		"parameter": map[string]any{"type": "string"},
	})
	shared["not"] = map[string]any{"properties": map[string]any{"cause": map[string]any{"enum": []string{"invalid-profile", signedCause, rawCompiledProfileCause, "requires-supervision", "requires-known-supervision", "unavailable-on-platform", "removed-at-os", "unknown-key", payloadEnabledCause, reservedPatcherDomainCause}}}, "required": []string{"cause"}}
	schemas["MDMProfileUploadFailure"] = shared
	schemas["MDMDuplicateLayerClaim"] = closedOpenAPIObject([]string{"error", "cause", "retryable", "key", "claimant"}, map[string]any{
		"error": map[string]any{"const": "invalid-state"}, "cause": map[string]any{"const": "duplicate-layer-claim"}, "retryable": map[string]any{"const": false},
		"key": map[string]any{"type": "string"}, "claimant": mdmLayerSourceOpenAPI(),
	})
	accepted := pppcJSONResponse("Profile queued for evaluation or delivery. A layer receipt is not a decision to deliver.", "MDMProfileDelivery")
	accepted["headers"] = map[string]any{"Link": map[string]any{
		"description": "For a layer receipt, rel=monitor names the profile list for this enrolment. Read it with operations.read and match layerAssignmentId and layerRevision.",
		"schema":      map[string]any{"type": "string"},
	}}
	paths["/api/v1/mdm/profiles"] = map[string]any{"post": map[string]any{
		"summary": "Import a raw configuration profile or upload it to an enrolment",
		"description": "Browser uploads require fresh operations.create authority. An Owner or Admin with recent identity-provider confirmation may use this raw upload route. " +
			"A custom profile also requires a fleet-wide Owner or Admin holding operations.create and software.manage (never a delegated custom role). A profile is custom unless it holds exactly one payload of a type in Apple's schema, other than com.apple.ManagedClient.preferences, and no profile keys beyond PayloadContent, PayloadDisplayName, PayloadIdentifier, PayloadScope, PayloadType, PayloadUUID and PayloadVersion. An upload without enrolmentId, one with interactive presentation and one that replaces a custom profile require it whatever they hold. " +
			"Without enrolmentId, an upload by a browser or an Owner- or Admin-issued agent credential stores a new unassigned profile for later group assignment. Omitting the target does not queue delivery or replace an existing profile. Target-specific validation happens when evaluating an assignment. " +
			"With enrolmentId, an agent credential uploads and replaces profiles under the same rules as its issuer. " +
			"FileVault escrow and FileVault enablement payloads can't be uploaded as raw profiles. Refusal occurs before storage and before idempotency replay. A payload type or key the generated Apple schema marks supervised-only is refused with 400 and named in payloadType, and in parameter when the key path is short and made of safe characters, when the target is explicitly unsupervised (requires-supervision) or its supervision is unknown (requires-known-supervision). A key or payload type the target's platform does not offer (unavailable-on-platform), that its OS version removed (removed-at-os, with replacement when the generated metadata names one) or that Apple's schema does not define (unknown-key) is refused with 400 and named in payloadType, and in parameter when the key path is short and made of safe characters (otherwise parameter is omitted, never truncated). " +
			"PayloadEnabled, which vendor profiles often carry, is accepted when it is true. Any other value is refused with 400 (payload-enabled-not-true), because Apple documents no effect for it. " +
			"A profile that carries App Auto-Patch or other patcher preferences is refused with 400 (reserved-patcher-domain). Use the App Auto-Patch settings instead.",
		"security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}, {"AgentCredentialBearer": []string{}}},
		"parameters": agentOmitsBrowserHeaders([]map[string]any{
			{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()},
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		}),
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMRawProfileUploadRequest"}}}},
		"responses": map[string]any{
			"201": pppcJSONResponse("Profile saved to the library without any assignment.", "MDMProfileLibraryImport"),
			"202": accepted,
			"400": map[string]any{"description": "Invalid profile, reserved compiled PPPC identifier, refused raw FileVault payload, a payload or key that requires supervision the target does not have, or a payload or key the target platform, its OS version or the generated Apple schema does not offer", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
				{"$ref": "#/components/schemas/MDMRawProfileRefusal"},
				{"$ref": "#/components/schemas/MDMRawCompiledPPPCRefusal"},
				{"$ref": "#/components/schemas/MDMSignedProfileRefusal"},
				{"$ref": "#/components/schemas/MDMProfileSupervisionRefusal"},
				{"$ref": "#/components/schemas/MDMProfileKeyRefusal"},
				{"$ref": "#/components/schemas/MDMProfilePayloadEnabledRefusal"},
				{"$ref": "#/components/schemas/MDMReservedPatcherDomainRefusal"},
				{"$ref": "#/components/schemas/MDMProfileUploadFailure"},
			}}}}},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"409": map[string]any{"description": "Conflict. A library import cannot reuse an existing profile identifier or reuse its request key with different bytes. A targeted opaque profile cannot reuse a materialised profile UUID with different bytes (cause profile-uuid-reused). An identical device PPPC claim under another assignment is not stored and returns duplicate-layer-claim with the setting key and existing claimant.", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
				{"$ref": "#/components/schemas/MDMDuplicateLayerClaim"},
				{"type": "object", "not": map[string]any{"required": []string{"cause"}, "properties": map[string]any{"cause": map[string]any{"const": "duplicate-layer-claim"}}}},
			}}}}},
			"503": map[string]any{"description": "Dependency unavailable"},
		},
	}}
	schemas["MDMProfileLibraryRestoreRequest"] = closedOpenAPIObject([]string{"restoreProfileId", "expectedRevision", "reinstall"}, map[string]any{"restoreProfileId": map[string]any{"type": "string", "format": "uuid", "description": "An earlier stored file of this profile. Restores create a new revision and keep existing installations."}, "expectedRevision": map[string]any{"type": "integer", "minimum": 1}, "reinstall": map[string]any{"const": false}})
	schemas["MDMProfileLibraryRevisionRequest"] = closedOpenAPIObject([]string{"profile", "expectedRevision", "reinstall"}, map[string]any{
		"profile":          map[string]any{"type": "string", "contentEncoding": "base64", "description": "Unsigned XML configuration profile with the library profile's PayloadIdentifier."},
		"expectedRevision": map[string]any{"type": "integer", "minimum": 1, "description": "The current revision number the caller replaces. Another value returns 409."},
		"reinstall":        map[string]any{"type": "boolean", "description": "True reinstalls on every target that already holds an earlier revision. False keeps each of those targets on its exact earlier revision, so only newly assigned targets receive this one. There is no default."},
	})
	idList := func(description string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string", "format": "uuid"}, "description": description}
	}
	schemas["MDMProfileLibraryReplacement"] = closedOpenAPIObject([]string{"profileId", "revision", "previousProfileId", "reinstall", "workloads", "standingAssignments"}, map[string]any{
		"profileId":           map[string]any{"type": "string", "format": "uuid", "description": "The stored row of the new revision."},
		"revision":            map[string]any{"type": "integer", "minimum": 2},
		"previousProfileId":   map[string]any{"type": "string", "format": "uuid"},
		"reinstall":           map[string]any{"type": "boolean"},
		"workloads":           idList("Group assignment workloads that publish an earlier revision. Republish each with this profileId as its source: with reinstall its existing targets move to this revision, otherwise they keep their earlier one and only new targets receive this revision."),
		"standingAssignments": idList("Standing all-devices layer assignments pinned to an earlier revision. A pin is a floor: each already serves this revision without a re-pin, and with reinstall the devices that hold an earlier one move to it. To roll back, upload a new revision."),
	})
	paths["/api/v1/mdm/profiles/library/{profileId}/revisions"] = map[string]any{"post": map[string]any{
		"summary":     "Replace a library profile with a new file",
		"description": "Requires a fleet-wide Owner or Admin browser session holding operations.create and software.manage (never a delegated custom role) or an Owner- or Admin-issued agent credential. profileId is any stored revision of the library profile. The file must keep the profile's PayloadIdentifier and differ from the current revision, and its PayloadUUID must not reuse an earlier revision's with different bytes (cause profile-uuid-reused). No target is chosen and nothing is delivered by this call. The response lists the assignments that still serve an earlier revision; the reinstall choice is recorded on the revision, so a later publication of a listed workload follows it.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}, {"AgentCredentialBearer": []string{}}},
		"parameters": agentOmitsBrowserHeaders([]map[string]any{
			{"name": "profileId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()},
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		}),
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{map[string]any{"$ref": "#/components/schemas/MDMProfileLibraryRevisionRequest"}, map[string]any{"$ref": "#/components/schemas/MDMProfileLibraryRestoreRequest"}}}}}},
		"responses": map[string]any{
			"201": pppcJSONResponse("New revision stored. A replay with the same key and file returns the same revision.", "MDMProfileLibraryReplacement"),
			"400": map[string]any{"description": "Invalid request or profile, including a different PayloadIdentifier", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{
				{"$ref": "#/components/schemas/MDMRawProfileRefusal"},
				{"$ref": "#/components/schemas/MDMRawCompiledPPPCRefusal"},
				{"$ref": "#/components/schemas/MDMSignedProfileRefusal"},
				{"$ref": "#/components/schemas/MDMProfilePayloadEnabledRefusal"},
				{"$ref": "#/components/schemas/MDMReservedPatcherDomainRefusal"},
				{"$ref": "#/components/schemas/MDMProfileUploadFailure"},
			}}}}},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"404": map[string]any{"description": "profileId is not a library profile revision"},
			"409": map[string]any{"description": "Conflict: a stale expectedRevision, an archived profile, a file identical to the current revision, a reused PayloadUUID (cause profile-uuid-reused), or the request key reused with a different file."},
			"503": map[string]any{"description": "Dependency unavailable"},
		},
	}}
	schemas["MDMProfileFormRevisionSettings"] = closedOpenAPIObject([]string{"displayName", "payloadType", "payload"}, map[string]any{
		"displayName":  map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
		"payloadType":  map[string]any{"type": "string", "description": "Generated Apple profile payload type outside ManagedClient.preferences, login scripts and FileVault."},
		"payloadScope": map[string]any{"type": "string", "enum": []string{"System", "User"}},
		"payload":      map[string]any{"type": "object", "description": "Structured settings validated and rendered on the server into an unsigned configuration profile."},
	})
	schemas["MDMProfileFormRevisionRequest"] = closedOpenAPIObject([]string{"expectedRevision", "settings", "reinstall", "groupIds", "copy"}, map[string]any{
		"expectedRevision": map[string]any{"type": "integer", "minimum": 0, "description": "Current revision number for an in-place edit (minimum 1 when copy is false)."},
		"settings":         map[string]any{"$ref": "#/components/schemas/MDMProfileFormRevisionSettings"},
		"reinstall":        map[string]any{"type": "boolean"},
		"groupIds":         idList("Named device groups to cover and assign. Required non-empty when copy is true."),
		"copy":             map[string]any{"type": "boolean", "description": "When true, creates a distinct profile identifier assigned to groupIds while preserving the original item."},
	})
	schemas["MDMProfileFormRevisionResult"] = closedOpenAPIObject([]string{"profileId", "revision", "profileIdentifier", "reinstall", "assignmentIds"}, map[string]any{
		"profileId":         map[string]any{"type": "string", "format": "uuid"},
		"revision":          map[string]any{"type": "integer", "minimum": 1},
		"profileIdentifier": map[string]any{"type": "string"},
		"reinstall":         map[string]any{"type": "boolean"},
		"assignmentIds":     idList("Group layer assignment identifiers created or advanced for groupIds."),
	})
	paths[mdmProfileLibraryFormRevisionsPath] = map[string]any{"post": map[string]any{
		"summary":     "Save a server-rendered settings-form revision or local copy of a library profile",
		"description": "Requires operations.create. Validates and renders settings on the server with no raw file input. When copy is false, a limited caller may edit only when at least one current assignment exists and every current and proposed assignment targets a named group covered by a complete role assignment; shared, unassigned and fleet-wide items require fleet-wide operations.create. When copy is true, creates a distinct identifier and authorised group assignments together while preserving the original and all import restrictions.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}, {"AgentCredentialBearer": []string{}}},
		"parameters": agentOmitsBrowserHeaders([]map[string]any{
			{"name": "profileId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()},
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		}),
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMProfileFormRevisionRequest"}}}},
		"responses": map[string]any{
			"201": pppcJSONResponse("Form revision or local copy stored.", "MDMProfileFormRevisionResult"),
			"400": map[string]any{"description": "Invalid request or settings"},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"404": map[string]any{"description": "Profile not found or not visible"},
			"409": map[string]any{"description": "Conflict: stale expectedRevision, archived profile, identical content, missing group layer priority or a Git-owned assignment. A code-owned response identifies the resource key and source revision."},
			"503": map[string]any{"description": "Dependency unavailable"},
		},
	}}
	list := map[string]any{
		"summary":     "List profile deliveries for an enrolment",
		"description": "Requires operations.read. Match a layer upload by layerAssignmentId and layerRevision. evaluation_withheld means the latest layer evaluation considered that revision but a conflict blocked it; layerConflict names the first blocking key and its claimants. evaluation_selected means the accepted layer generation contains the revision, not that the device applied it. evaluation_pending does not establish selection or delivery. Rejected means the compiler refused the exact current revision for this device without replacing the accepted generation. rejectionReason distinguishes UUID reuse, failed target validation and potential overlap with an interactive offer. The list includes rejected standing profile revisions as well as device-scoped assignments. Mutation receipts still report evaluation_pending.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []any{
			map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"responses": map[string]any{"200": pppcJSONResponse("Profile deliveries", "MDMProfileDeliveryList")},
	}
	describeMDMRouteFailures(list, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
	paths["/api/v1/mdm/profiles/enrolments/{enrolmentId}"] = map[string]any{"get": list}
	assignmentID := map[string]any{"type": "string", "format": "uuid"}
	download := closedOpenAPIObject([]string{"assignmentId", "revision", "profileId", "displayName"}, map[string]any{
		"assignmentId": assignmentID, "profileId": assignmentID, "revision": map[string]any{"type": "integer", "minimum": 1}, "displayName": map[string]any{"type": "string"},
	})
	schemas["MDMProfileDeliveryList"] = closedOpenAPIObject([]string{"deliveries"}, map[string]any{
		"deliveries":          map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/MDMProfileDelivery"}},
		"assignmentDownloads": map[string]any{"type": "array", "items": download, "description": "Verified dispatched or fetched assignment revisions without an equivalent download on a delivery row."},
	})
	// The refusals above echo a key path from the uploaded profile: bound it.
	boundRefusalParametersOpenAPI(schemas)
	addMDMProfileDeliveryRetryOpenAPI(paths, schemas)
	addMDMProfileDownloadOpenAPI(paths)
	addMDMProfileBackupOpenAPI(paths, schemas)
}

func addMDMProfileBackupOpenAPI(paths, schemas map[string]any) {
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return
	}
	upload := paths["/api/v1/mdm/profiles"].(map[string]any)["post"].(map[string]any)
	id := map[string]any{"type": "string", "format": "uuid"}
	key := map[string]any{"type": "string", "minLength": 1, "maxLength": limits.ResourceKeyASCIIBytes, "pattern": "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"}
	text := map[string]any{"type": "string", "maxLength": limits.GeneralStringUTF8Bytes}
	schemas["MDMProfileBackupRestoreRequest"] = closedOpenAPIObject([]string{"apiVersion", "kind", "key", "desiredState", "spec"}, map[string]any{
		"apiVersion": map[string]any{"const": fleetconfig.APIVersion}, "kind": map[string]any{"const": "MDMProfile"},
		"key":          key,
		"desiredState": map[string]any{"const": "present"},
		"spec":         fleetMDMProfileSpec(text, id, fleetMDMGroupRef(key)),
	})
	mdmLimits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		return
	}
	parameters := []any{map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": id}}
	for _, parameter := range upload["parameters"].([]map[string]any) {
		if parameter["name"] == "Idempotency-Key" {
			parameter = map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": mdmLimits.IdempotencyKeyMinimumASCIIBytes, "maxLength": mdmLimits.IdempotencyKeyMaximumASCIIBytes}}
		}
		parameters = append(parameters, parameter)
	}
	responses := map[string]any{}
	for status, response := range upload["responses"].(map[string]any) {
		if status != "201" {
			responses[status] = response
		}
	}
	responses["409"] = map[string]any{"description": "Conflict. The destination already has this profile's assignment identity, current or retracted, so restore does not replace it; or the exported profile has masked values (cause " + mdmProfileBackupMaskedCause + "). Enter the masked values in the profile and upload it with the ordinary upload route."}
	paths[mdmProfileBackupRestorePath] = map[string]any{"post": map[string]any{
		"summary":     "Restore an uploaded profile from a fleet export to an enrolment",
		"description": "Requires operations.create covering the destination enrolment when both the restored profile and any latest stored revision under its identifier pass FromSettingsForm; otherwise requires a fleet-wide Owner or Admin session holding operations.create and software.manage (never a delegated custom role) or a full-access Owner or Admin agent credential. Send one exported MDMProfile resource file, not the fleet root or transport envelope. The path enrolment is the destination; the resource's source enrolments and groups are references only and are never applied. The profile passes the same validation as an ordinary upload. Restore is create-only. A 202 reports evaluation_pending, not installation: read the enrolment's profile list for its evaluation.",
		"security":    upload["security"], "parameters": parameters,
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMProfileBackupRestoreRequest"}}}},
		"responses":   responses,
	}}
}

func addMDMProfileDownloadOpenAPI(paths map[string]any) {
	paths[mdmAssignmentDownloadPath] = mobileconfigDownloadOperation("enrolmentId", "assignmentId",
		"Download a delivered configuration profile assignment revision",
		"Requires operations.read and device-secrets.reveal in the enrolment scope. An agent also needs agent:device-secrets. Returns the exact unsigned profile verified against a sent InstallProfile command or an authenticated declarative profile fetch for the requested assignment revision. Declarative fetches must belong to the enrolment's current authentication generation. Personalised bytes are available only for retained send attempts. Successful access is audited.",
		"Exact dispatched or fetched profile bytes", "The assignment revision is unavailable", "revision", "profileId")
	paths[mdmProfileDownloadPath] = mobileconfigDownloadOperation("enrolmentId", "deliveryId",
		"Download an eligible delivered configuration profile",
		"Requires operations.read. Returns exact unsigned bytes proved by a recorded InstallProfile dispatch or an authenticated declarative profile fetch in the enrolment's current authentication generation. A declarative reference is not a fetch, and a fetch does not prove installation. Within the target device scope, admins with device-secrets.reveal can also download profiles containing credentials and personalised bytes retained for the current send attempt. Agent credentials need agent:device-secrets for this access. Unavailable bytes return 404, never a redacted or reconstructed copy. Successful access is audited against the stored profile revision and delivery.",
		"Exact dispatched or fetched profile bytes", "The delivery is not available to download")
	paths[mdmSavedProfileDownloadPath] = mobileconfigDownloadOperation("profileId", "",
		"Download an exact saved configuration profile revision",
		"Requires operations.read. Returns the original unsigned bytes for the profile revision shown in the configuration library, not a device delivery. Ineligible or unavailable bytes return 404. Successful access is audited against the stored revision. The enrolment profile signer does not sign configuration profile downloads.",
		"Exact saved authoring bytes", "The saved revision is not available to download")
}

func addMDMEditorRevisionDownloadOpenAPI(document map[string]any, path, editor string) {
	paths := document["paths"].(map[string]any)
	paths[path] = mobileconfigDownloadOperation("documentId", "revisionId",
		"Download an exact saved "+editor+" editor revision",
		"Requires operations.read. Returns the original unsigned authoring bytes for the named document revision, not unsaved edits or evidence of a device delivery. Unavailable or ineligible bytes return 404. A revision with no profile bytes, such as a FileVault exclusion, cannot be downloaded. Successful access is audited against the stored profile and editor revision.",
		"Exact saved authoring bytes", "The saved revision is not available to download")
}

func mobileconfigDownloadOperation(firstID, secondID, summary, description, okDescription, missingDescription string, extra ...string) map[string]any {
	parameters := []map[string]any{{"name": firstID, "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}
	if secondID != "" {
		parameters = append(parameters, map[string]any{"name": secondID, "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}})
	}
	for _, name := range extra {
		schema := map[string]any{"type": "string", "format": "uuid"}
		if name == "revision" {
			schema = map[string]any{"type": "integer", "minimum": 1}
		}
		parameters = append(parameters, map[string]any{"name": name, "in": "path", "required": true, "schema": schema})
	}
	parameters = append(parameters,
		map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	)
	operation := map[string]any{
		"summary":     summary,
		"description": description,
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  parameters,
		"responses": map[string]any{
			"200": map[string]any{"description": okDescription, "content": map[string]any{mobileconfigContentType: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}, "headers": map[string]any{"Content-Disposition": map[string]any{"schema": map[string]any{"type": "string"}}}},
			"404": map[string]any{"description": missingDescription},
		},
	}
	describeMDMRouteFailures(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	return map[string]any{"get": operation}
}

func profileDeliveryIssueOpenAPI() map[string]any {
	id := map[string]any{"type": "string", "format": "uuid"}
	return closedOpenAPIObject([]string{"actionId", "profileIdentifier", "action", "state", "failedCommandUuid", "status", "observedAt"}, map[string]any{
		"actionId": id, "failedCommandUuid": id,
		"profileIdentifier": map[string]any{"type": "string"}, "action": map[string]any{"type": "string"},
		"state":      map[string]any{"type": "string", "enum": []string{"parked", "failed", "pending", "resolved"}},
		"status":     map[string]any{"type": "string", "enum": []string{"Error", "CommandFormatError"}},
		"observedAt": map[string]any{"type": "string", "format": "date-time"},
		"errorCode":  map[string]any{"type": "integer", "format": "int64"},
	})
}

func addMDMProfileDeliveryRetryOpenAPI(paths, schemas map[string]any) {
	id := map[string]any{"type": "string", "format": "uuid"}
	parameters := func(retry bool) []map[string]any {
		params := []map[string]any{
			{"name": "enrolmentId", "in": "path", "required": true, "schema": id},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		}
		if retry {
			params = append(params,
				map[string]any{"name": "actionId", "in": "path", "required": true, "schema": id},
				map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}})
		}
		return params
	}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	schemas["MDMProfileDeliveryIssues"] = closedOpenAPIObject([]string{"issues"}, map[string]any{"issues": map[string]any{"type": "array", "items": profileDeliveryIssueOpenAPI()}})
	read := map[string]any{
		"summary":     "Read current profile delivery actions with recorded device refusals",
		"description": "Requires operations.read. A refusal remains visible after retry and is not current installation evidence.",
		"security":    security, "parameters": parameters(false),
		"responses": map[string]any{"200": pppcJSONResponse("Profile delivery issues", "MDMProfileDeliveryIssues")},
	}
	describeMDMRouteFailures(read, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	paths[mdmProfileDeliveryIssuesPath] = map[string]any{"get": read}
	retry := map[string]any{
		"summary":     "Request a retry of one failed or parked profile delivery action",
		"description": "Requires fresh operations.create. The command UUID must match the current failed attempt. A retry resets the refusal budget without changing the assignment or removing previous evidence.",
		"security":    security, "parameters": parameters(true),
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"failedCommandUuid"}, map[string]any{"failedCommandUuid": id})}}},
		"responses":   map[string]any{"202": map[string]any{"description": "Retry requested. The delivery worker will recheck the current assignment before sending another command."}},
	}
	describeMDMRouteFailures(retry, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
	paths[mdmProfileDeliveryRetryPath] = map[string]any{"post": retry}
}

// describeMDMRouteFailures keeps the newly published layer/profile-list error
// responses aligned with writeFailure without changing legacy operation schemas.
func describeMDMRouteFailures(operation map[string]any, codes map[string]string) {
	addOpenAPIErrorSchemas(operation, codes)
	for status, code := range codes {
		response := operation["responses"].(map[string]any)[status].(map[string]any)
		response["content"].(map[string]any)["application/json"] = map[string]any{"schema": closedOpenAPIObject(
			[]string{"error", "cause", "retryable", "requestId"}, map[string]any{
				"error": map[string]any{"const": code}, "cause": map[string]any{"type": "string"},
				"retryable": map[string]any{"type": "boolean"}, "requestId": map[string]any{"type": "string"},
				"parameter": map[string]any{"type": "string"},
			},
		)}
	}
}
