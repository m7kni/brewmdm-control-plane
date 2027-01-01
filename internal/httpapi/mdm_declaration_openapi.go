package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func addMDMDeadlineAcknowledgementSchemas(schemas map[string]any) {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return
	}
	localDeadline := map[string]any{"type": "string", "pattern": `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$`, "description": "Calendar-valid device-local deadline literal, no time zone or fractions."}
	fingerprint := map[string]any{"type": "string", "minLength": sha256.Size * 2, "maxLength": sha256.Size * 2, "pattern": "^[0-9a-f]+$", "description": "Server-computed fingerprint of the exact mutation, including its idempotency identity; use the challenged request with the same key."}
	extension := map[string]any{"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "version": map[string]any{"type": "string", "description": "Normalized numeric OS version, with trailing zero components removed; build does not distinguish replacement deadlines."}, "beforeDeadline": localDeadline, "afterDeadline": localDeadline}
	schemas["MDMUpdateDeadlineExtension"] = closedOpenAPIObject([]string{"enrolmentId", "version", "beforeDeadline", "afterDeadline"}, extension)
	ack := map[string]any{}
	for k, v := range extension {
		ack[k] = v
	}
	ack["reason"] = map[string]any{"type": "string", "minLength": 1, "maxLength": limits.ReasonUTF8Bytes, "description": "Nonblank UTF-8 reason, bounded by encoded bytes, audited with the transaction actor."}
	ack["mutationFingerprint"] = fingerprint
	schemas["MDMUpdateDeadlineAcknowledgement"] = closedOpenAPIObject([]string{"enrolmentId", "version", "beforeDeadline", "afterDeadline", "reason", "mutationFingerprint"}, ack)
	schemas["MDMUpdateDeadlineAcknowledgements"] = map[string]any{"type": "array", "maxItems": limits.Targets * limits.Workloads, "items": map[string]any{"$ref": "#/components/schemas/MDMUpdateDeadlineAcknowledgement"}, "description": "Exact inline acknowledgements by a live Owner or Admin, never a blanket override or reusable token. Stale, mismatched, duplicate and replayed approvals fail closed. Preview never spends or audits approval."}
	schemas["MDMUpdateDeadlineConflict"] = closedOpenAPIObject([]string{"error", "deadlineExtensions", "deadlineMutationFingerprint", "requestId"}, map[string]any{"error": map[string]any{"const": "update-deadline-acknowledgement-required"}, "deadlineExtensions": map[string]any{"type": "array", "maxItems": limits.Targets * limits.Workloads, "items": map[string]any{"$ref": "#/components/schemas/MDMUpdateDeadlineExtension"}}, "deadlineMutationFingerprint": fingerprint, "requestId": map[string]any{"type": "string", "minLength": 1}})
}

func addMDMDeclarationOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	addMDMDeadlineAcknowledgementSchemas(schemas)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}

	boundedAssetBytes, archiveAssetBytes := declarationAssetBounds()
	canonicalID := map[string]any{"type": "string", "format": "uuid", "description": "Canonical non-zero UUID text."}
	classes := []string{"activation", "asset", "configuration", "management"}
	schemas["MDMDeclarationSaveRequest"] = closedOpenAPIObject([]string{"class", "type", "identifier", "payload", "enrolmentIds"}, map[string]any{
		"deadlineAcknowledgements": map[string]any{"$ref": "#/components/schemas/MDMUpdateDeadlineAcknowledgements"},
		"declarationId":            map[string]any{"type": "string", "format": "uuid", "description": "Canonical non-zero UUID for an immutable revision; omit when creating."},
		"class":                    map[string]any{"type": "string", "enum": classes},
		"type":                     map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Nonempty UTF-8 declaration type, at most 255 encoded bytes, validated for the class and every target."},
		"identifier":               map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "UTF-8 identifier of at most 255 encoded bytes without C0 controls, DEL or '/'."},
		"payload":                  map[string]any{"type": "string", "minLength": 4, "maxLength": 43692, "contentEncoding": "base64", "description": "Canonical padded standard base64 without CR/LF of the inner declaration Payload JSON object, at most 32768 decoded bytes. Requires valid Unicode, no duplicate keys at any depth, no trailing JSON and at most 32 nested containers. Decoded bytes are preserved for idempotency."},
		"enrolmentIds":             map[string]any{"type": "array", "minItems": 0, "maxItems": 64, "uniqueItems": true, "items": canonicalID},
		"protectedValues":          protectedValuesOpenAPI(),
		"displayName":              map[string]any{"type": "string", "minLength": 1, "maxLength": declarationDisplayNameBound(), "description": "Optional operator-chosen name of the declaration: valid UTF-8 of 1 to the declarationDisplayNameUtf8Bytes limit in api/admin-api-limits.v1.json encoded bytes, " + declarationDisplayNameRefusals + ". Omit to leave a stored name unchanged; a save never clears it. A non-empty name sent with a save sets it along with the new revision; PUT /api/v1/mdm/declarations/{declarationId}/display-name renames without a revision and, with an empty name, clears it. The name is returned by the builder library."},
		"asset": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"contentType", "contentBase64"}, "properties": map[string]any{
			"contentType":   map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "pattern": "^[^\\r\\n]+$", "description": "Single-line media type with optional parameters."},
			"contentBase64": map[string]any{"type": "string", "minLength": 4, "maxLength": base64.StdEncoding.EncodedLen(boundedAssetBytes), "contentEncoding": "base64", "description": fmt.Sprintf("Canonical padded standard base64 asset bytes, at most %d decoded bytes (the declarationAssetBytes limit in api/admin-api-limits.v1.json). A larger file goes through POST %s.", boundedAssetBytes, mdmDeclarationUploadPath)},
		}, "description": "Upload for an MDM-authenticated, file-backed asset. On create it is required; on a revision of an existing file-backed asset it replaces the file under the same identifier with a new revision (earlier revisions keep their bytes). Omit for inline assets, explicitly public data references and metadata-only revisions. Forbidden for non-asset classes."},
	})
	schemas["MDMDeclarationRestoreRequest"] = closedOpenAPIObject([]string{"declarationId", "restoreRevisionId", "expectedRevisionId", "expectedEnrolmentIds"}, map[string]any{"declarationId": canonicalID, "restoreRevisionId": canonicalID, "expectedRevisionId": canonicalID, "expectedEnrolmentIds": map[string]any{"type": "array", "maxItems": 64, "uniqueItems": true, "items": canonicalID, "description": "Exact reviewed enrolments. An empty list requires a declaration without current deployment authority."}})
	schemas["MDMDeclarationSaveResponse"] = closedOpenAPIObject([]string{"declarationId", "state"}, map[string]any{"declarationId": canonicalID, "state": map[string]any{"const": "saved"}})
	schemas["MDMDeclarationRenameRequest"] = closedOpenAPIObject([]string{"displayName"}, map[string]any{
		"displayName": map[string]any{"type": "string", "maxLength": declarationDisplayNameBound(), "description": "The new display name: valid UTF-8 of 1 to the declarationDisplayNameUtf8Bytes limit in api/admin-api-limits.v1.json encoded bytes, " + declarationDisplayNameRefusals + ". The empty string clears the name. The member is required: leaving it out is a 400 and changes nothing."},
	})
	schemas["MDMDeclarationRenameResponse"] = closedOpenAPIObject([]string{"declarationId", "displayName"}, map[string]any{
		"declarationId": canonicalID,
		"displayName":   map[string]any{"oneOf": []any{map[string]any{"type": "string", "minLength": 1, "maxLength": declarationDisplayNameBound()}, map[string]any{"type": "null"}}, "description": "The stored name after the request; null when the declaration has no name."},
	})
	schemas["MDMDeclarationAssignmentRequest"] = closedOpenAPIObject([]string{"declarationId", "enrolmentId"}, map[string]any{"declarationId": canonicalID, "enrolmentId": canonicalID, "deadlineAcknowledgements": map[string]any{"$ref": "#/components/schemas/MDMUpdateDeadlineAcknowledgements"}})
	schemas["MDMDeclarationAssignmentResponse"] = closedOpenAPIObject([]string{"declarationId", "enrolmentId", "state"}, map[string]any{"declarationId": canonicalID, "enrolmentId": canonicalID, "state": map[string]any{"const": "assigned"}})
	schemas["MDMDeclarationUnassignmentResponse"] = closedOpenAPIObject([]string{"declarationId", "enrolmentId", "state"}, map[string]any{"declarationId": canonicalID, "enrolmentId": canonicalID, "state": map[string]any{"const": "unassigned"}})
	schemas["MDMDeclarativeEnableRequest"] = closedOpenAPIObject([]string{"acknowledgeIrreversible"}, map[string]any{"acknowledgeIrreversible": map[string]any{"const": true}})
	schemas["MDMDeclarativeEnableResponse"] = closedOpenAPIObject([]string{"enrolmentId", "commandUuid", "requestedAt", "declarationsToken", "state", "newlyEnabled", "irreversible", "warning"}, map[string]any{
		"enrolmentId": canonicalID, "commandUuid": canonicalID, "requestedAt": map[string]any{"type": "string", "format": "date-time"},
		"declarationsToken": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}, "state": map[string]any{"const": "queued"},
		"newlyEnabled": map[string]any{"type": "boolean"}, "irreversible": map[string]any{"const": true},
		"warning": map[string]any{"const": "Declarative device management cannot be turned off on this channel; it can only be emptied."},
	})
	syncRequest := closedOpenAPIObject([]string{}, map[string]any{})
	delete(syncRequest, "required")
	schemas["MDMDeclarativeSyncRequest"] = syncRequest
	schemas["MDMDeclarativeSyncResponse"] = closedOpenAPIObject([]string{"enrolmentId", "commandUuid", "requestedAt", "declarationsToken", "state"}, map[string]any{
		"enrolmentId": canonicalID, "commandUuid": canonicalID,
		"requestedAt":       map[string]any{"type": "string", "format": "date-time"},
		"declarationsToken": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"},
		"state":             map[string]any{"const": "queued"},
	})

	// This envelope is local to declaration mutations. Keep generic API errors
	// unchanged, and enumerate safe causes instead of publishing diagnostics.
	schemas["MDMDeclarationPayloadRefusal"] = closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"error":                 map[string]any{"const": "invalid-request"},
		"cause":                 map[string]any{"type": "string", "enum": []string{mdmschema.PayloadKeyRequired, mdmschema.PayloadKeyUnknown, mdmschema.PayloadValueType, mdmschema.PayloadValueRefused, mdmschema.PayloadCondition, mdmschema.PayloadAgentDenied, mdmschema.PayloadAgentIdentity, mdmschema.PayloadAgentNotAllowed}, "description": "Why the declaration payload is refused. By the pinned Apple schema: a required key is absent or blank, a key is not described, a value has another type, a value is outside Apple's choices, bounds or encoding, or a presence condition between keys does not hold. To keep the BrewMDM agent running under an app.settings binary policy: a deny rule matches the agent's signature, a deny rule names no exact team or signing identifier that shows it is about another binary, or a stored allow list lacks the agent. Nothing was stored or sent. A device's own report about a delivered declaration is never returned here; it is in the declaration status reads."},
		"parameter":             refusalParameterOpenAPI("Key path of the refused value, with array positions as segments. Present only when it is short and made of safe characters."),
		"declarationIdentifier": refusalParameterOpenAPI("Present when the refused payload is already stored. Save a corrected revision of this declaration, or unassign it, then retry."),
		"retryable":             map[string]any{"const": false},
		"requestId":             map[string]any{"type": "string", "minLength": 1},
	})
	schemas["MDMDeclarationProtectedHeaderRefusal"] = closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"error":     map[string]any{"const": "invalid-request"},
		"cause":     map[string]any{"type": "string", "enum": []string{declarative.ProtectedHeaderDecisionRequired, declarative.ProtectedHeaderValueRequired}, "description": "protected-header-decision-required means the stored revision holds a protected header that this save neither keeps, replaces nor removes. protected-header-value-required means the save keeps a protected header on a relay whose HTTP2RelayURL or HTTP3RelayURL changed, so its value must be supplied again. Nothing was stored."},
		"parameter": refusalParameterOpenAPI("Key path of the protected header, with the relay index as a segment."),
		"retryable": map[string]any{"const": false},
		"requestId": map[string]any{"type": "string", "minLength": 1},
	})
	schemas["MDMDeclarationMutationBadRequest"] = closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"error":     map[string]any{"const": "invalid-request"},
		"cause":     map[string]any{"type": "string", "enum": []string{"The request could not be validated.", "requires-supervision", "requires-known-supervision"}, "description": "requires-supervision means the target is explicitly unsupervised for generated supervised-only metadata; requires-known-supervision means the required supervision evidence is unknown. Other invalid requests retain the generic validation cause. ADE alone does not establish supervision."},
		"retryable": map[string]any{"const": false},
		"requestId": map[string]any{"type": "string", "minLength": 1},
	})

	// The only named 409 cause of an unassignment. Other 409s keep the generic
	// invalid-state body, so this is enumerated rather than free text.
	schemas["MDMDeclarationUnassignConflict"] = closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"error":     map[string]any{"const": "invalid-state"},
		"cause":     map[string]any{"type": "string", "enum": []string{"cohort-owned-assignment", "standing-owned-assignment"}, "description": "cohort-owned-assignment means the assignment belongs to a cohort and cannot be removed by a direct unassignment; withdraw it through the cohort. standing-owned-assignment means a fleet-wide layer assignment owns it; retract that assignment or exclude a group. Nothing is changed."},
		"retryable": map[string]any{"const": false},
		"requestId": map[string]any{"type": "string", "minLength": 1},
	})

	// A stored name that the invisible-character constraint refuses (it predates
	// the constraint, which is NOT VALID) blocks every later write of that
	// declaration row until the name is renamed or cleared.
	schemas["MDMDeclarationDisplayNameNeedsRepair"] = closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"error":     map[string]any{"const": "invalid-state"},
		"cause":     map[string]any{"const": "display-name-needs-repair", "description": "The declaration still holds a stored display name that the display name rule now refuses, so no revision can be saved for it. Nothing was saved. Rename the declaration to a valid name, or clear its name, with PUT /api/v1/mdm/declarations/{declarationId}/display-name, then save again; a save that sends a valid displayName repairs the name itself."},
		"retryable": map[string]any{"const": false},
		"requestId": map[string]any{"type": "string", "minLength": 1},
	})

	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	parameters := []map[string]any{
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie."},
		{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema(), "description": "Exactly one visible ASCII key with no commas or spaces; replays the exact durable response for this actor and request."},
		{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Must equal the configured canonical HTTPS console origin."},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	base := func(summary, description, requestSchema, successStatus, successSchema string) map[string]any {
		description += " Browser authentication, including every replay, requires a credential-backed OperationsCreate session (Owner, Admin or Operator under the current capability matrix), the paired session/CSRF cookies and X-CSRF-Token. Requests have no query string or Content-Encoding header. A key belongs to the actor across all four routes and survives session refresh; reuse with a different operation, target or request is a 409. Success receipts do not expire, replay returns the original status/body without new effects or audit, and failed transactions leave the key retryable."
		operation := map[string]any{
			"summary": summary, "description": description, "security": security, "parameters": parameters,
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + requestSchema}}}},
			"responses":   map[string]any{successStatus: map[string]any{"description": "Accepted", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + successSchema}}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Dependency unavailable"}},
		}
		addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
		if requestSchema == "MDMDeclarationSaveRequest" || requestSchema == "MDMDeclarationAssignmentRequest" {
			operation["description"] = description + " Deadline continuity persists per enrolment and normalized OS version through full withdrawal and retarget until that enrolment ends. A new enrolment identity starts fresh. Distinct-build supplemental additions remain allowed while earlier enforcements stay live. Later deadlines require exact inline Owner/Admin acknowledgements; deferral-day increases do not. Approval-bearing requests are single-use and return 409 on replay, unlike ordinary durable receipt replay."
			conflict := operation["responses"].(map[string]any)["409"].(map[string]any)
			content := conflict["content"].(map[string]any)["application/json"].(map[string]any)
			content["schema"] = map[string]any{"oneOf": []any{content["schema"], map[string]any{"$ref": "#/components/schemas/MDMUpdateDeadlineConflict"}}}
		}
		if requestSchema == "MDMDeclarationSaveRequest" {
			conflict := operation["responses"].(map[string]any)["409"].(map[string]any)
			content := conflict["content"].(map[string]any)["application/json"].(map[string]any)
			content["schema"] = map[string]any{"anyOf": []any{content["schema"], map[string]any{"$ref": "#/components/schemas/MDMDeclarationDisplayNameNeedsRepair"}}}
			operation["description"] = operation["description"].(string) + " A declaration whose stored display name the display name rule now refuses answers 409 with cause display-name-needs-repair until it is renamed or cleared." +
				" For com.apple.asset.data only, reference an already-public, non-secret file without uploading it. The inner payload contains only Authentication (Type set to None) and Reference (DataURL, ContentType, positive integer Size in bytes and lowercase hexadecimal Hash-SHA-256). The URL must use HTTPS with a separate DNS hostname from the private asset listener and no user info, query or fragment. BrewMDM neither fetches nor hosts the file. A revision cannot change an asset's delivery mode."
		}
		badRequest := operation["responses"].(map[string]any)["400"].(map[string]any)
		badRequest["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{map[string]any{"$ref": "#/components/schemas/MDMDeclarationMutationBadRequest"}, map[string]any{"$ref": "#/components/schemas/MDMDeclarationPayloadRefusal"}}}}}
		if requestSchema == "MDMDeclarationSaveRequest" {
			content := badRequest["content"].(map[string]any)["application/json"].(map[string]any)
			schema := content["schema"].(map[string]any)
			schema["oneOf"] = append(schema["oneOf"].([]any), map[string]any{"$ref": "#/components/schemas/MDMDeclarationProtectedHeaderRefusal"})
			operation["description"] = operation["description"].(string) + " A save of a declaration whose stored revision holds protected relay headers says in protectedValues what becomes of each one, or is refused naming the first it passes over. A save that supplies or keeps a protected value requires an Owner or Admin, or their agent credential, and assigns the revision to its retained and new targets. The existing total body cap includes protectedValues."
		}
		return operation
	}
	paths["/api/v1/mdm/declarations"] = map[string]any{"post": base("Save an immutable MDM declaration revision", "Requires a credential-backed OperationsCreate browser session. A declaration that can carry an administrator's own code also requires an Owner or Admin holding fleet-wide operations.create and software.manage (never a delegated custom role): com.apple.configuration.services.background-tasks, com.apple.asset.data, com.apple.configuration.package, and com.apple.configuration.app.managed when it names a ManifestURL. Assignments are additive, with at most 64 supplied plus persisted targets in the union. A create needs a target; an edit may supply an empty array only with an existing assignment. Immutable declaration identity must match on edits, and a duplicate revision or identifier conflicts. Outer JSON member order/whitespace and target-array order do not change request identity; changing whitespace, member order or numeric spelling within the decoded payload under the same key conflicts. Use the dedicated sync request with a new key for an explicit device sync.", "MDMDeclarationSaveRequest", "200", "MDMDeclarationSaveResponse")}
	saveOperation := paths["/api/v1/mdm/declarations"].(map[string]any)["post"].(map[string]any)
	saveOperation["description"] = saveOperation["description"].(string) + " An Owner or Admin with a recent sign-in can instead restore immutable content by revision ID after reviewing the exact current revision and target list. Changes to either refuse the restore."
	saveOperation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"] = map[string]any{"oneOf": []any{map[string]any{"$ref": "#/components/schemas/MDMDeclarationSaveRequest"}, map[string]any{"$ref": "#/components/schemas/MDMDeclarationRestoreRequest"}}}

	// The shared base text describes idempotent receipts, which this route does not have.
	rename := base("Rename an MDM declaration without a new revision", "", "MDMDeclarationRenameRequest", "200", "MDMDeclarationRenameResponse")
	rename["description"] = "Changes or clears the display name of one operator-authored declaration in place. No revision is created, no revision or revision author changes, and nothing is sent to a device: the name is console text. A non-empty displayName sets the name and an empty one clears it; a request that would leave the stored name as it is succeeds without a change or an audit event, and a missing displayName is a 400 that changes nothing. Requires a credential-backed OperationsCreate browser session (no passkey step-up; Owner, Admin or Operator under the current capability matrix), the paired session/CSRF cookies and X-CSRF-Token. The route replaces state, so it rejects an Idempotency-Key. Requests have no query string or Content-Encoding header. A real change writes one value-free mdm.declaration.renamed audit event naming the actor and the declaration, never the name. An unknown declaration is a 409 and one not authored through the operator route is a 400; both leave the name unchanged."
	rename["parameters"] = []map[string]any{
		parameters[0], parameters[2], parameters[3], parameters[4],
		{"name": "declarationId", "in": "path", "required": true, "schema": canonicalID},
	}
	paths["/api/v1/mdm/declarations/{declarationId}/display-name"] = map[string]any{"put": rename}
	uploadMetadata := map[string]any{}
	for name, property := range schemas["MDMDeclarationSaveRequest"].(map[string]any)["properties"].(map[string]any) {
		if name != "asset" && name != "protectedValues" && name != "deadlineAcknowledgements" {
			uploadMetadata[name] = property
		}
	}
	schemas["MDMDeclarationUploadMetadata"] = closedOpenAPIObject([]string{"class", "type", "identifier", "payload", "enrolmentIds"}, uploadMetadata)
	upload := base("Upload the file of an MDM asset declaration", "Saves a file-backed, MDM-authenticated asset declaration with its file sent as raw bytes, for files larger than the JSON save can carry. Send multipart/form-data with exactly two parts in this order: declaration, the save JSON (class asset, without asset, protectedValues or deadlineAcknowledgements), then file, with a filename and a Content-Type that is the asset's media type. Without declarationId it creates the asset and needs a target; with declarationId it replaces the file under the same identifier with a new revision, and earlier revisions keep their bytes, so a device holding the earlier Reference can still fetch it. Credential files are sealed at rest and their Reference omits size and digest. "+fmt.Sprintf("Limits depend on the content, from api/admin-api-limits.v1.json: a credential, or a com.apple.asset.data file of a JSON, property list, XML or text media type, is at most %d bytes (declarationAssetBytes); any other com.apple.asset.data file, such as a service or background-task archive, is at most %d bytes (declarationArchiveAssetBytes). ", boundedAssetBytes, archiveAssetBytes)+"Inline assets and explicitly public data references take no file. The request is authorised for operations.create before its body is read. A com.apple.asset.data file also requires an Owner or Admin holding fleet-wide operations.create and software.manage (never a delegated custom role), checked before anything is stored. The whole multipart body is also capped at declarationArchiveAssetBytes plus the browser authentication outer ingress budget for metadata and framing.", "MDMDeclarationUploadMetadata", "200", "MDMDeclarationSaveResponse")
	upload["requestBody"] = map[string]any{"required": true, "content": map[string]any{"multipart/form-data": map[string]any{
		"schema": closedOpenAPIObject([]string{"declaration", "file"}, map[string]any{
			"declaration": map[string]any{"type": "string", "contentMediaType": "application/json", "contentSchema": map[string]any{"$ref": "#/components/schemas/MDMDeclarationUploadMetadata"}},
			"file":        map[string]any{"type": "string", "format": "binary", "description": fmt.Sprintf("The asset file, 1 to %d bytes by the content limits above.", archiveAssetBytes)},
		}),
		"encoding": map[string]any{"declaration": map[string]any{"contentType": "application/json"}, "file": map[string]any{"contentType": "*/*"}},
	}}}
	paths[mdmDeclarationUploadPath] = map[string]any{"post": upload}
	paths["/api/v1/mdm/declarations/assignments"] = map[string]any{"post": base("Assign an MDM declaration", "Requires OperationsCreate authority. Assigning a protected relay also requires an Owner or Admin or their agent credential. The target is validated and its persisted manifest/token is recomputed in the same transaction; replay returns the durable response without a second effect.", "MDMDeclarationAssignmentRequest", "200", "MDMDeclarationAssignmentResponse")}
	// Settings exclusivity is independent of enforcement deadline continuity.
	for _, path := range []string{"/api/v1/mdm/declarations", "/api/v1/mdm/declarations/assignments"} {
		operation := paths[path].(map[string]any)["post"].(map[string]any)
		operation["description"] = operation["description"].(string) + " Each enrolment may receive at most one com.apple.configuration.softwareupdate.settings declaration across native and cohort assignments. Save (including revisions adding targets) and Assign refuse a different settings declaration identity with 409 invalid-state, without changing revisions or assignments. Re-attaching the same settings identity is idempotent. One settings declaration may coexist with valid enforcement declarations; Notifications, Deferrals (including increased deferral days) and AutomaticActions do not independently cause a conflict."
		operation["responses"].(map[string]any)["409"].(map[string]any)["description"] = "State conflict, including a different softwareupdate.settings declaration already assigned to any affected enrolment (native or cohort). No revision or assignment is committed on refusal."
	}
	unassign := base("Unassign an MDM declaration", "Requires OperationsCreate authority. Removing the final assignment leaves an enabled channel with an empty manifest; replay returns the durable response without a second effect. An assignment owned by a cohort (assignments[].ownership is cohort on the declarations read) is refused with 409 invalid-state and cause cohort-owned-assignment, changing nothing; only the cohort's own withdrawal removes it. An assignment owned by a fleet-wide layer assignment (ownership all-devices) is refused the same way with cause standing-owned-assignment. A direct assignment of a declaration a fleet-wide assignment already delivers to the enrolment takes that row over.", "MDMDeclarationAssignmentRequest", "200", "MDMDeclarationUnassignmentResponse")
	unassignConflict := unassign["responses"].(map[string]any)["409"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	// The generic body also matches the named cause, so the alternatives are
	// anyOf rather than oneOf.
	unassignConflict["schema"] = map[string]any{"anyOf": append(unassignConflict["schema"].(map[string]any)["oneOf"].([]any), map[string]any{"$ref": "#/components/schemas/MDMDeclarationUnassignConflict"})}
	paths["/api/v1/mdm/declarations/unassignments"] = map[string]any{"post": unassign}
	enable := base("Request declarative-management enablement", "Requires OperationsCreate authority on the signed-in session (no passkey step-up) and the literal acknowledgement. Declarative device management cannot be turned off on this channel; it can only be emptied. A 202 confirms queue acceptance only, not device reconciliation. Same-key replay returns the original command UUID, token and timestamp; a new key requests another current-token sync.", "MDMDeclarativeEnableRequest", "202", "MDMDeclarativeEnableResponse")
	enable["parameters"] = append(append([]map[string]any(nil), parameters...), map[string]any{
		"name": "enrolmentId", "in": "path", "required": true, "schema": canonicalID,
	})
	paths["/api/v1/mdm/enrolments/{enrolmentId}/declarative-management"] = map[string]any{"post": enable}
	sync := base("Request declarative-management synchronization", "", "MDMDeclarativeSyncRequest", "202", "MDMDeclarativeSyncResponse")
	sync["description"] = "Requires mdm.remote-operations on the normal signed-in browser session, without step-up. Authority is checked again inside the effect transaction before and after the idempotency receipt lock, after the manifest and delivery-target locks, and before commit. This operation only requests synchronization for an already-enabled channel; it never enables DDM or creates a manifest. A 202 confirms queue acceptance only, not device reconciliation. The response and durable replay preserve the manifest token captured by the committed request. Equal-key replay returns the original committed response without a new command, queue row, wake, audit event or receipt. Missing or inactive DDM state is rejected."
	sync["parameters"] = append(append([]map[string]any(nil), parameters...), map[string]any{
		"name": "enrolmentId", "in": "path", "required": true, "schema": canonicalID,
	})
	paths["/api/v1/mdm/enrolments/{enrolmentId}/declarative-management/sync"] = map[string]any{"post": sync}
}

// This documentation is mounted only when the existing authorized device-read
// route is composed. Declarative mutation availability does not imply that GET.
func addMDMTypedSchemas(document map[string]any) {
	for _, version := range []int{2, 3, 4, 5, 6} {
		addMDMTypedSchemaVersion(document, version)
	}
	_, schemas := openAPIComponents(document)
	schemas["MDMTypedDeviceFacts"] = map[string]any{"description": "Typed device facts. Versions 2 to 5 are stored formats, each adding items to the one before; version 5 is the current stored document and an iPhone read presents it whole. Version 6 is presentation only and is never stored: a Mac read of a current document is presented as version 6, the current items without the iOS-only passcode and mdm booleans, so a Mac sees every typed item macOS supports and no item it cannot report.", "oneOf": []any{map[string]any{"$ref": "#/components/schemas/MDMTypedDeviceFactsV2"}, map[string]any{"$ref": "#/components/schemas/MDMTypedDeviceFactsV3"}, map[string]any{"$ref": "#/components/schemas/MDMTypedDeviceFactsV4"}, map[string]any{"$ref": "#/components/schemas/MDMTypedDeviceFactsV5"}, map[string]any{"$ref": "#/components/schemas/MDMTypedDeviceFactsV6"}}}
}

func addMDMTypedSchemaVersion(document map[string]any, version int) {
	_, schemas := openAPIComponents(document)
	variants := []any{}
	complete := []any{}
	definitions, _ := statusfacts.DefinitionsForVersion(version)
	for _, d := range definitions {
		value := map[string]any{"type": d.Kind}
		if d.Kind == "string" {
			if len(d.Enum) > 0 {
				value["enum"] = d.Enum
			}
		} else if statusfacts.IsDictionary(d.Kind) {
			fields := map[string]any{}
			switch d.Kind {
			case "software-update-install-reason":
				fields["reason"] = map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"system-settings", "install-tonight", "auto-update", "notification", "setup-assistant", "command-line", "mdm", "declaration"}}}
				fields["declaration-id"] = map[string]any{"type": "string"}
			case "software-update-pending-version":
				fields["os-version"] = map[string]any{"type": "string"}
				fields["build-version"] = map[string]any{"type": "string"}
				fields["target-local-date-time"] = map[string]any{"type": "string", "pattern": `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$`, "description": "Calendar-valid local deadline literal; no offset, Z or fractional seconds."}
			case "software-update-failure-reason":
				fields["count"] = map[string]any{"type": "integer", "minimum": 0, "maximum": 9007199254740991}
				fields["reason"] = map[string]any{"type": "string"}
				fields["timestamp"] = map[string]any{"type": "string", "format": "date-time"}
			}
			value = closedOpenAPIObject(d.Required, fields)
			if d.Kind == "software-update-install-reason" {
				value["dependentSchemas"] = map[string]any{"declaration-id": map[string]any{"properties": map[string]any{"reason": map[string]any{"contains": map[string]any{"const": "declaration"}}}}}
			}
			if d.Kind == "software-update-failure-reason" {
				value["if"] = map[string]any{"properties": map[string]any{"count": map[string]any{"const": 0}}}
				value["then"] = map[string]any{"not": map[string]any{"anyOf": []any{map[string]any{"required": []string{"reason"}}, map[string]any{"required": []string{"timestamp"}}}}}
			}
		} else if statusfacts.IsList(d.Kind) {
			fields := map[string]any{"observedAt": map[string]any{"type": "string", "format": "date-time"}, "reportId": map[string]any{"type": "string", "format": "uuid"}}
			for name, kind := range d.Fields {
				field := map[string]any{"type": kind}
				if enums := statusfacts.FieldEnum(kind); len(enums) > 0 {
					field = map[string]any{"type": "string", "enum": enums}
				}
				if kind == "integer" {
					field["minimum"] = -(1<<53 - 1)
					field["maximum"] = 1<<53 - 1
				}
				if kind == "background-task-launchd" {
					field = backgroundLaunchdOpenAPI()
				}
				if name == "identifier" {
					field["minLength"] = 1
				}
				fields[name] = field
			}
			required := append([]string{"observedAt", "reportId"}, d.Required...)
			record := closedOpenAPIObject(required, fields)
			if d.Kind == "background-tasks" {
				record["dependentSchemas"] = map[string]any{"launchd": map[string]any{"properties": map[string]any{"type": map[string]any{"enum": []string{"daemon", "agent"}}}}}
			}
			value = map[string]any{"type": "array", "maxItems": 4096, "items": record}
		}
		properties := map[string]any{"statusItem": map[string]any{"const": d.Name}, "kind": map[string]any{"const": d.Kind}, "state": map[string]any{"enum": []string{"reported", "partial", "invalid", "unreported"}}, "observedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"}, "reportId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}, "value": map[string]any{"anyOf": []any{value, map[string]any{"type": "null"}}}}
		item := closedOpenAPIObject([]string{"statusItem", "kind", "state", "observedAt", "reportId", "value"}, properties)
		observed := map[string]any{"properties": map[string]any{"state": map[string]any{"const": "reported"}, "value": value, "observedAt": map[string]any{"type": "string", "format": "date-time"}, "reportId": map[string]any{"type": "string", "format": "uuid"}}}
		invalid := map[string]any{"properties": map[string]any{"state": map[string]any{"const": "invalid"}, "value": map[string]any{"type": "null"}, "observedAt": map[string]any{"type": "string", "format": "date-time"}, "reportId": map[string]any{"type": "string", "format": "uuid"}}}
		if statusfacts.IsList(d.Kind) {
			observed["properties"].(map[string]any)["state"] = map[string]any{"enum": []string{"reported", "partial", "invalid"}}
			invalid["properties"].(map[string]any)["value"] = value
		}
		unreported := map[string]any{"properties": map[string]any{"state": map[string]any{"const": "unreported"}, "value": map[string]any{"type": "null"}, "observedAt": map[string]any{"type": "null"}, "reportId": map[string]any{"type": "null"}}}
		if statusfacts.IsList(d.Kind) {
			item["oneOf"] = []any{observed, unreported}
		} else {
			item["oneOf"] = []any{observed, invalid, unreported}
		}
		variants = append(variants, item)
		complete = append(complete, map[string]any{"contains": map[string]any{"type": "object", "required": []string{"statusItem"}, "properties": map[string]any{"statusItem": map[string]any{"const": d.Name}}}, "minContains": 1, "maxContains": 1})
	}
	schemaName := "MDMTypedDeviceFactsV2"
	switch version {
	case 3:
		schemaName = "MDMTypedDeviceFactsV3"
	case 4:
		schemaName = "MDMTypedDeviceFactsV4"
	case 5:
		schemaName = "MDMTypedDeviceFactsV5"
	case 6:
		schemaName = "MDMTypedDeviceFactsV6"
	}
	schemas[schemaName] = closedOpenAPIObject([]string{"schemaVersion", "items"}, map[string]any{"schemaVersion": map[string]any{"const": version}, "items": map[string]any{"type": "array", "minItems": len(variants), "maxItems": len(variants), "items": map[string]any{"oneOf": variants}, "allOf": complete}})
	switch version {
	case 3:
		schemas[schemaName].(map[string]any)["description"] = "Retained version 3 format, the stored typed document before the iOS passcode items."
	case 6:
		schemas[schemaName].(map[string]any)["description"] = "Presentation-only macOS view, never stored: the current typed items without the iOS-only items, so it is exactly the set a Mac subscribes to."
	}
}

func agentPackageHistorySchema() map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/MDMAgentPackageStatus"}}
}

func agentPackageHistoryTruncatedSchema() map[string]any {
	return map[string]any{"const": true, "description": "Older history is omitted to fit the read budget. Current intents are listed first."}
}

func addMDMDeviceFactsOpenAPI(document map[string]any) {
	addMDMTypedSchemas(document)
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}

	schemas["MDMAgentPackageStatus"] = closedOpenAPIObject([]string{"deliveryId", "declarationIdentifier", "requestedBundleIdentifier", "declaredVersion", "intentCurrent", "intentState", "observation", "packageIdentifier", "packageState", "installedVersion", "observedAt", "reportId"}, map[string]any{
		"deliveryId":                map[string]any{"type": "string", "format": "uuid"},
		"declarationIdentifier":     map[string]any{"type": "string"},
		"requestedBundleIdentifier": map[string]any{"type": "string", "description": "Operator-requested manifest identity, not server-verified package identity."},
		"declaredVersion":           map[string]any{"type": "string"},
		"intentCurrent":             map[string]any{"type": "boolean"},
		"intentState":               map[string]any{"enum": []string{"current", "replaced", "historical"}},
		"observation":               map[string]any{"enum": []string{"unknown", "observed", "unavailable"}},
		"packageIdentifier":         map[string]any{"type": []string{"string", "null"}},
		"packageState":              map[string]any{"enum": []any{nil, "optional", "queued", "prompting-for-consent", "downloading", "installing", "installed", "failed"}},
		"installedVersion":          map[string]any{"type": []string{"string", "null"}, "description": "Only present for an unambiguous current-generation package.list item linked by exact declaration-identifier, with state installed and a reported nonempty version. ACKs, desired versions, legacy and stale reports never prove installation."},
		"observedAt":                map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"reportId":                  map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
	})
	schemas["MDMDeviceReadWithTypedFacts"] = map[string]any{"type": "object", "required": []string{"deviceId", "agent", "mdm"}, "properties": map[string]any{"deviceId": map[string]any{"type": "string", "format": "uuid"}, "agent": map[string]any{"type": []string{"object", "null"}}, "mdm": map[string]any{"type": "object", "required": []string{"declarative"}, "properties": map[string]any{"declarative": map[string]any{"type": "object", "required": []string{"status", "channels"}, "properties": map[string]any{"status": map[string]any{"enum": []string{"observed", "unavailable"}}, "channels": map[string]any{"type": "array", "items": map[string]any{"type": "object", "required": []string{"deviceFacts", "agentPackages"}, "properties": map[string]any{"deviceFacts": map[string]any{"$ref": "#/components/schemas/MDMTypedDeviceFacts"}, "agentPackages": agentPackageHistorySchema(), "agentPackagesTruncated": agentPackageHistoryTruncatedSchema(), "statusEntriesDropped": map[string]any{"type": "integer", "minimum": 1, "description": "Entries left out of the status reports applied since the last full report was applied. Omitted when none were."}, "maintenanceRetries": maintenanceRetriesSchema(), "manifestEvaluationKind": map[string]any{"enum": []string{"stale-answer", "evaluation-failed"}, "description": "Outcome of the generation-qualified manifest marker. Omitted when the marker is absent or its cause is unknown."}}}}}}}}}}
	operation := map[string]any{"summary": "Read device MDM channels and typed device-reported facts", "description": "Existing authorized device read. Each declarative channel includes the typed registry of its platform: the complete v5 registry for an iPhone, and the presentation-only v6 Mac view (the v5 items without the iOS-only ones) for a Mac; retained v2 remains independently documented/readable; absent evidence is explicitly unreported with null provenance. Observation timestamps are server receipt/application time, not device measurement time or channel lastReportAt. Partial/invalid lists cannot prove absence; managed certificates/accounts are not exhaustive inventories and declarative packages are not Homebrew inventory. Certificate DER is excluded from the typed document; raw statusFacts remain unchanged; only SecurityInfo/SecurityInfo/FirewallSettings has a new closed v1 inventory envelope. Background-task values report registration, never execution or enforcement; launchd program arguments are excluded from the safe projection. Response-byte budgeting includes typed bytes and does not truncate device facts. Agent package history is bounded and current-first, with truncation indicated separately. No device-recorded/live proof is implied. Status subscription authoring and typed ingestion ship on with MDM.", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": []map[string]any{{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the CSRF cookie, including on GET."}}, "responses": map[string]any{"200": map[string]any{"description": "Authorized device view, with unchanged channel metadata and raw evidence plus required typed facts", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMDeviceReadWithTypedFacts"}}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Device not found"}, "503": map[string]any{"description": "Read unavailable or byte budget exceeded"}}}
	rotation := closedOpenAPIObject([]string{"deviceChannelId", "available", "reason", "state"}, map[string]any{
		"deviceChannelId": map[string]any{"type": "string", "minLength": 1, "maxLength": 255},
		"available":       map[string]any{"type": "boolean"},
		"reason":          map[string]any{"type": []string{"string", "null"}},
		"state":           map[string]any{"enum": []any{nil, "queued", "in_flight", "awaiting_confirmation", "unknown_outcome", "completed", "failed"}},
	})
	rotation["description"] = "Advisory read-only rotation eligibility and latest attempt, omitted unless the rotation route is composed and the reader has a fresh native Owner or Admin session. No mutation probes or key material; POST re-proves authority and eligibility."
	mdmProperties := schemas["MDMDeviceReadWithTypedFacts"].(map[string]any)["properties"].(map[string]any)["mdm"].(map[string]any)["properties"].(map[string]any)
	mdmProperties["fileVaultRotation"] = rotation
	mdmProperties["suggestedDeviceChannelId"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "Only for browser sessions that can confirm a suggested link."}
	mdmProperties["conflictingReport"] = map[string]any{"type": "boolean"}
	release := closedOpenAPIObject([]string{"enrolmentId", "ade", "awaitingConfiguration", "observedAt", "available", "reason"}, map[string]any{
		"enrolmentId":           map[string]any{"type": "string", "format": "uuid"},
		"ade":                   map[string]any{"type": "boolean"},
		"awaitingConfiguration": map[string]any{"type": []string{"boolean", "null"}},
		"observedAt":            map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"available":             map[string]any{"type": "boolean"},
		"reason":                map[string]any{"type": []string{"string", "null"}},
	})
	release["description"] = "Advisory read-only eligibility for the Owner or Admin Setup Assistant release (DeviceConfigured through the remote-operations route), omitted unless that route is composed, the reader has a fresh native Owner or Admin session and the device channel is a Mac, or supervised iPhone or iPad, device enrolment. awaitingConfiguration is the latest signed TokenUpdate's report (null when none). available requires an active ADE enrolment awaiting configuration with no DeviceConfigured queued, in flight or acknowledged. POST re-proves authority and eligibility."
	mdmProperties["setupAssistantRelease"] = release
	mdmProperties["correlationAuthor"] = correlationAuthorOpenAPISchema("Latest manual binding author for the displayed correlation, only on authorised browser device reads. Attribution does not change eligibility or authority.")
	schemas["MDMDeviceIdentity"] = closedOpenAPIObject([]string{"deviceId", "enrolmentId"}, map[string]any{
		"deviceId":    map[string]any{"type": "string", "format": "uuid"},
		"enrolmentId": map[string]any{"type": []string{"string", "null"}, "format": "uuid", "description": "The single verified device-channel enrolment, or null. Does not imply action eligibility."},
	})
	operation["parameters"] = browserSessionParameters(append(operation["parameters"].([]map[string]any), map[string]any{
		"name": "view", "in": "query", "schema": map[string]any{"type": "string", "enum": []string{"identity"}},
		"description": "Use identity for just the correlated device-channel enrolment ID. Omit for the full device view.",
	}), false)
	response := operation["responses"].(map[string]any)["200"].(map[string]any)
	response["description"] = "Authorised full device view, or device identity when view=identity"
	response["content"].(map[string]any)["application/json"].(map[string]any)["schema"] = map[string]any{"oneOf": []map[string]any{
		{"$ref": "#/components/schemas/MDMDeviceReadWithTypedFacts"}, {"$ref": "#/components/schemas/MDMDeviceIdentity"},
	}}
	paths["/api/v1/devices/{deviceId}/mdm"] = map[string]any{"get": operation}
}

// declarationDisplayNameRefusals is the wire description of the characters the
// display name rule refuses; declarative.DisplayNameRefusal is the rule.
const declarationDisplayNameRefusals = "without C0 or C1 controls, DEL, bidirectional embedding, override or isolate characters, the line and paragraph separators (U+2028, U+2029), the direction marks LRM, RLM and ALM (U+200E, U+200F, U+061C), the zero-width characters U+200B, U+200C, U+200D and U+2060, or the byte order mark U+FEFF, and with no leading or trailing whitespace (refused, never trimmed)"

// declarationAssetBounds is the bounded and archive hosted asset file limits
// from api/admin-api-limits.v1.json.
func declarationAssetBounds() (bounded, archive int) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	return int(limits.DeclarationAssetBytes), int(limits.DeclarationArchiveAssetBytes) // #nosec G115 -- the limits authority rejects values at or above MaxInt32.
}

// declarationDisplayNameBound is the display name byte limit from the admin API
// limits file; a character count never exceeds it, so it is a valid maxLength.
func declarationDisplayNameBound() int {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	return int(limits.DeclarationDisplayNameUTF8Bytes) // #nosec G115 -- the limits authority rejects values at or above MaxInt32.
}

// protectedValuesOpenAPI is the closed grammar decodeProtectedValues reads.
func protectedValuesOpenAPI() map[string]any {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	// The limits authority rejects values at or above MaxInt32.
	entry := func(member string, schema map[string]any, description string) map[string]any {
		result := closedOpenAPIObject([]string{"relayIndex", "header", member}, map[string]any{
			"relayIndex": map[string]any{"type": "integer", "minimum": 0, "description": "Index into Relays of the relay that carries the header."},
			"header":     map[string]any{"type": "string", "minLength": 1, "maxLength": limits.DeclarationProtectedHeaderUTF8Bytes, "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$", "description": "HTTP header field name, compared without regard to case. Hop-by-hop and message framing fields (such as Connection, Host, Content-Length, Transfer-Encoding and Upgrade) are refused; Proxy-Authorization is accepted."},
			member:       schema,
		})
		result["description"] = description
		return result
	}
	return map[string]any{
		"type": "array", "minItems": 1, "maxItems": limits.DeclarationProtectedValueItems,
		"description": "Relay authentication headers decided beside the payload, for com.apple.configuration.network.relay only (an Apple network.relay example carries an Authorization header inline). A supplied value is sealed under protected custody, so reads, exports and audit never show it, and it is never returned. The payload holds neither the header nor any reference to it: reference text anywhere in a supplied payload is refused, and a credential-named header in the payload is still refused. Every protected header of the stored revision needs an entry here, at its stored relay index: a value replaces it, keep carries it into the new revision, and remove drops it. A save that passes over one is refused naming it. A kept header stays with its relay: when that relay's HTTP2RelayURL or HTTP3RelayURL changes, its value must be supplied again. Bounds come from api/admin-api-limits.v1.json.",
		"items": map[string]any{"oneOf": []any{
			entry("value", map[string]any{"type": "string", "minLength": 1, "maxLength": limits.DeclarationProtectedValueUTF8Bytes, "pattern": "^[!-~]([ -~]*[!-~])?$", "writeOnly": true, "description": "Header value: printable ASCII with no space at either end."}, "Adds the header, or replaces the stored value."),
			entry("keep", map[string]any{"const": true}, "Keeps the stored value of this relay index and header."),
			entry("remove", map[string]any{"const": true}, "Removes this protected header of the stored revision."),
		}},
	}
}
