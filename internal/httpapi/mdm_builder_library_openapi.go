package httpapi

// addMDMBuilderLibraryOpenAPI documents the builder library reads (A2, A3, A4)
// beside the frozen catalogue reads. Member sets match package builderread;
// TestMDMBuilderLibraryOpenAPIMatchesGoContract pins them.
func addMDMBuilderLibraryOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	text := map[string]any{"type": "string"}
	nullableText := map[string]any{"type": []string{"string", "null"}}
	texts := map[string]any{"type": "array", "items": text}
	count := map[string]any{"type": "integer", "minimum": 0}
	stamp := map[string]any{"type": "string", "format": "date-time"}
	uuidText := map[string]any{"type": "string", "format": "uuid"}
	readStatus := map[string]any{"type": "string", "enum": []string{"empty", "complete", "partial"}}
	worst := map[string]any{"type": "string", "enum": []string{"OK", "WARN", "FAIL", "INFO", "RETIRED"}}
	targets := closedOpenAPIObject([]string{"total", "ok", "warn", "fail", "withdrawing", "unactivated"}, map[string]any{"total": count, "ok": count, "warn": count, "fail": count, "withdrawing": count, "unactivated": count})
	groupNames := map[string]any{"type": []string{"array", "null"}, "uniqueItems": true, "items": map[string]any{"type": "string", "minLength": 1}, "description": "Current standing group names for this authored profile, one name per group. Null when the browser session lacks persisted device-groups.read or the caller is not a browser session. An empty array means the names were read and none matched. Claim counts are independent of name visibility."}
	layer := map[string]any{"type": []string{"object", "null"}, "additionalProperties": false, "required": []string{"groups", "devices", "groupNames"}, "properties": map[string]any{"groups": count, "devices": count, "groupNames": groupNames, "groupIds": map[string]any{"type": "array", "items": uuidText, "uniqueItems": true, "description": "Current standing group IDs in the same order as groupNames, subject to the same authority. Omitted when none can be shown."}}}
	item := closedOpenAPIObject([]string{"kind", "id", "identifier", "name", "class", "type", "payloadTypes", "revisionId", "revisionCount", "updatedAt", "targets", "layerAssignments", "worst"}, map[string]any{
		"kind": map[string]any{"type": "string", "enum": []string{"declaration", "profile"}}, "id": text, "identifier": text, "name": nullableText,
		"class": map[string]any{"type": "string", "enum": []string{"configuration", "activation", "asset", "management", "profile"}}, "type": nullableText,
		"editorKind":      map[string]any{"type": "string", "enum": []string{"pppc", "filevault", "sysext"}, "description": "Present for a profile created by a typed policy editor."},
		"libraryRevision": map[string]any{"type": "integer", "minimum": 1, "description": "Present for a library profile: the number of its current revision, which revisionId names. Replace it with POST /api/v1/mdm/profiles/library/{profileId}/revisions using this number as expectedRevision."},
		"payloadTypes":    texts, "revisionId": uuidText, "revisionCount": count, "updatedAt": stamp, "targets": targets, "layerAssignments": layer, "worst": worst,
		"standingPlatforms": map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "enum": []string{"supported", "macos", "ios", "tvos", "watchos", "visionos"}}, "description": "Platforms selected by current standing all-devices claims. Omitted when none are set."},
	})
	library := closedOpenAPIObject([]string{"status", "readAt", "items"}, map[string]any{"status": readStatus, "readAt": stamp, "items": map[string]any{"type": "array", "items": item}})
	declaration := closedOpenAPIObject([]string{"id", "identifier", "class", "type"}, map[string]any{"id": text, "identifier": text, "class": text, "type": text})
	revision := closedOpenAPIObject([]string{"ordinal", "id", "createdAt", "current", "reportedTargets", "author"}, map[string]any{"ordinal": count, "id": uuidText, "createdAt": stamp, "current": map[string]any{"type": "boolean"}, "reportedTargets": count, "author": nullableText})
	revisions := closedOpenAPIObject([]string{"status", "declaration", "revisions"}, map[string]any{"status": readStatus, "declaration": declaration, "revisions": map[string]any{"type": "array", "items": revision}})
	profileRevision := closedOpenAPIObject([]string{"id", "createdAt", "author", "reinstall"}, map[string]any{"id": uuidText, "createdAt": stamp, "author": nullableText, "reinstall": map[string]any{"type": []string{"boolean", "null"}, "description": "The reinstall choice recorded when the file was numbered as a library revision: true when devices that held an earlier revision were to move to it, false when only newly assigned devices receive it. Null for a file no library revision numbers."}})
	profileRevisions := closedOpenAPIObject([]string{"status", "identifier", "profile", "revisions"}, map[string]any{
		"status":     map[string]any{"type": "string", "enum": []string{"complete", "partial"}},
		"identifier": text, "profile": profileRevision,
		"revisions": map[string]any{"type": "array", "minItems": 1, "items": profileRevision},
	})
	kind := map[string]any{"type": []string{"string", "null"}, "enum": []any{"object", "array", "string", "number", "boolean", "null", nil}}
	change := closedOpenAPIObject([]string{"path", "keys", "change", "fromKind", "toKind"}, map[string]any{"path": text, "keys": texts, "change": map[string]any{"type": "string", "enum": []string{"added", "removed", "changed"}}, "fromKind": kind, "toKind": kind})
	ref := closedOpenAPIObject([]string{"id", "createdAt"}, map[string]any{"id": uuidText, "createdAt": stamp})
	diff := closedOpenAPIObject([]string{"declaration", "from", "to", "changes", "truncated"}, map[string]any{"declaration": declaration, "from": ref, "to": ref, "changes": map[string]any{"type": "array", "maxItems": 2048, "items": change}, "truncated": map[string]any{"type": "boolean"}})
	reference := closedOpenAPIObject([]string{"identifier", "declarationId", "class", "type", "origin"}, map[string]any{"identifier": text, "declarationId": nullableText, "class": nullableText, "type": nullableText, "origin": nullableText})
	references := map[string]any{"type": "array", "items": reference}
	dependencies := closedOpenAPIObject([]string{"status", "declaration", "activatedBy", "activates", "assets", "referencedBy", "omittedReferences"}, map[string]any{"status": readStatus, "declaration": declaration, "activatedBy": references, "activates": references, "assets": references, "referencedBy": references, "omittedReferences": count})

	headers := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}}
	declarationParameter := map[string]any{"name": "declarationId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	responses := func(description string, schema map[string]any, notFound bool) map[string]any {
		result := map[string]any{
			"200": map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"},
			"403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable"},
		}
		if notFound {
			result["404"] = map[string]any{"description": "No such operator declaration or revision"}
		}
		return result
	}
	const authority = "Requires the existing fleet.read capability (owner, admin, operator and auditor), re-resolved in the read's own read-only transaction. "
	const excluded = "Never returns a configured value, server token, profile body, body digest or asset content."
	const metadata = authority + "Returns identifiers, revision ids, key paths and counts only; never a configured value, server token, profile body, body digest or asset content."
	with := func(extra ...map[string]any) []map[string]any { return append(extra, headers...) }
	paths[mdmBuilderLibraryPath] = map[string]any{"get": map[string]any{
		"summary": "List operator declarations and authored profiles together, worst target state first", "description": authority + "Profiles include current standing group names and IDs only with persisted browser device-groups.read, checked in the same transaction. Target counts deduplicate enrolments across assignment sources. Delivery reflects current server workflow or declaration status reports, not an assertion of current installed inventory. " + excluded,
		"security": security, "parameters": with(map[string]any{"name": "configurationId", "in": "query", "schema": uuidText, "description": "Read the current entry with this ID before the browse limit applies."}), "responses": responses("The configuration library", library, false),
	}}
	searchItem := closedOpenAPIObject([]string{"kind", "id", "name"}, map[string]any{
		"kind": map[string]any{"type": "string", "enum": []string{"profile", "declaration"}}, "id": uuidText, "name": text,
	})
	searchPage := closedOpenAPIObject([]string{"items", "truncated"}, map[string]any{
		"items": map[string]any{"type": "array", "items": searchItem}, "truncated": map[string]any{"type": "boolean"},
	})
	searchQuery := closedOpenAPIObject([]string{"search"}, map[string]any{"search": text})
	paths[mdmBuilderLibrarySearchPath] = map[string]any{"post": map[string]any{
		"summary":     "Find current configurations by name or identifier",
		"description": authority + "Matches before limiting results. Send the literal query in the body, not in the URL. " + excluded,
		"security":    security, "parameters": headers,
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": searchQuery}}},
		"responses":   responses("Matching configuration names and identities", searchPage, false),
	}}
	draft := closedOpenAPIObject([]string{"kind", "name", "payload"}, map[string]any{
		"kind": map[string]any{"type": "string", "enum": []string{"pppc", "filevault", "sysext"}},
		"name": text, "payload": map[string]any{"type": "object"},
	})
	paths[mdmBuilderProfileDuplicatePath] = map[string]any{"get": map[string]any{
		"summary":     "Read copyable settings from a typed profile editor",
		"description": "Requires FleetRead and OperationsCreate. Never returns enrolment, profile or document identities, private keys, certificates or assignments.",
		"security":    security, "parameters": with(map[string]any{"name": "profileId", "in": "path", "required": true, "schema": uuidText}),
		"responses": responses("Copyable settings", draft, true),
	}}
	olderRevisions := map[string]any{
		"name": "beforeRevisionId", "in": "query", "schema": uuidText,
		"description": "Exclusive cursor. Pass the last revision ID from a partial page to read older versions.",
	}
	profileResponses := responses("The exact stored profile and its recorded files", profileRevisions, true)
	profileResponses["404"] = map[string]any{"description": "No such recorded raw profile file"}
	paths[mdmBuilderProfileRevisionsPath] = map[string]any{"get": map[string]any{
		"summary":     "Read recorded files for an exact stored profile revision",
		"description": authority + "Lists every numbered library revision under the same PayloadIdentifier (including a rollback that re-uploads earlier bytes) and the earliest retained unnumbered raw-upload row for any other distinct file, most recently recorded first. Excludes typed editor and compiled records. Times are record storage times, not delivery times. Author is the recorded saving user's current display name, or null when unavailable. No author is inferred. " + excluded,
		"security":    security,
		"parameters":  with(map[string]any{"name": "profileId", "in": "path", "required": true, "schema": uuidText}, olderRevisions),
		"responses":   profileResponses,
	}}
	paths[mdmBuilderRevisionsPath] = map[string]any{"get": map[string]any{
		"summary": "List the immutable revisions of one operator declaration, newest first", "description": metadata,
		"security": security, "parameters": with(declarationParameter, olderRevisions), "responses": responses("Revisions, newest first", revisions, true),
	}}
	paths[mdmBuilderDiffPath] = map[string]any{"get": map[string]any{
		"summary": "Compare two revisions of one operator declaration by revision id", "description": metadata,
		"security": security, "parameters": with(declarationParameter, map[string]any{"name": "fromRevisionId", "in": "path", "required": true, "description": "A revision id of this declaration; another declaration's revision is 404", "schema": uuidText}, map[string]any{"name": "toRevisionId", "in": "path", "required": true, "description": "A revision id of this declaration; another declaration's revision is 404", "schema": uuidText}),
		"responses": responses("Key paths that differ, never values", diff, true),
	}}
	paths[mdmBuilderDependenciesPath] = map[string]any{"get": map[string]any{
		"summary": "Read activations, configurations and assets linked to one operator declaration", "description": metadata,
		"security": security, "parameters": with(declarationParameter), "responses": responses("Dependencies from current revisions", dependencies, true),
	}}
	addBrowserSessionPaths(document, paths)
}
