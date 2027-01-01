package httpapi

// addMDMBuilderDiffValuesOpenAPI documents the administrative revision diff with
// values (BMC-0400) beside the value-free fleet.read diff. Member sets match
// package builderread; TestMDMBuilderDiffValuesOpenAPIMatchesGoContract pins them.
func addMDMBuilderDiffValuesOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	text := map[string]any{"type": "string"}
	texts := map[string]any{"type": "array", "items": text}
	stamp := map[string]any{"type": "string", "format": "date-time"}
	uuidText := map[string]any{"type": "string", "format": "uuid"}
	kind := map[string]any{"type": []string{"string", "null"}, "enum": []any{"object", "array", "string", "number", "boolean", "null", nil}}
	// A configured value is any JSON value; null on a masked change and on a side
	// the revision does not have (fromKind/toKind say which).
	value := map[string]any{"description": "The configured JSON value on this side; null when masked or when this revision lacks the key"}
	declaration := closedOpenAPIObject([]string{"id", "identifier", "class", "type"}, map[string]any{"id": text, "identifier": text, "class": text, "type": text})
	ref := closedOpenAPIObject([]string{"id", "createdAt"}, map[string]any{"id": uuidText, "createdAt": stamp})
	change := closedOpenAPIObject([]string{"path", "keys", "change", "fromKind", "toKind", "masked", "from", "to"}, map[string]any{
		"path": text, "keys": texts, "change": map[string]any{"type": "string", "enum": []string{"added", "removed", "changed"}}, "fromKind": kind, "toKind": kind,
		"masked": map[string]any{"type": "boolean", "description": "True when the path crosses a sensitive member or either shown container holds one, classified by key name, payload-type path or inline declaration rules. Both values are then null; kinds still report presence."},
		"from":   value, "to": value,
	})
	diff := closedOpenAPIObject([]string{"declaration", "from", "to", "changes", "truncated"}, map[string]any{"declaration": declaration, "from": ref, "to": ref, "changes": map[string]any{"type": "array", "maxItems": 2048, "items": change}, "truncated": map[string]any{"type": "boolean", "description": "True when changes stop early at 2048 entries or at the responseBytes bound of api/admin-api-limits.v1.json"}})
	headers := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}}
	revisionParameter := func(name string) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "description": "A revision id of this declaration; another declaration's revision is 404", "schema": uuidText}
	}
	parameters := append([]map[string]any{{"name": "declarationId", "in": "path", "required": true, "schema": uuidText}, revisionParameter("fromRevisionId"), revisionParameter("toRevisionId")}, headers...)
	paths[mdmBuilderDiffValuesPath] = map[string]any{"get": map[string]any{
		"summary": "Compare two revisions of one operator declaration, with the old and new values",
		"description": "Requires a fresh native Owner or Admin session re-resolved and locked in the same transaction as the read; fleet.read, another role or a stale session is 403. " +
			"Values are masked even for the Owner, by key name (with the value's JSON kind) and by payload-type path (certificate and key data such as PKCS #12 PayloadContent, matched on the enclosing payload's PayloadType). The base64 items of a com.apple.declarations Declarations member are decoded and classified with the same rules; an item that does not decode to a JSON object, or exceeds the decoding bounds, is sensitive. If either shown container holds a sensitive member or item, both values are withheld as null, including when list items change payload type or list length. A successful read appends one value-free audit event naming the declaration and the two revision ids. " +
			"The value-free fleet.read diff stays at the sibling path without the trailing /values.",
		"security":   []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": parameters,
		"responses": map[string]any{
			"200": map[string]any{"description": "Key paths that differ with their old and new values", "content": map[string]any{"application/json": map[string]any{"schema": diff}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"},
			"403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "No such operator declaration or revision"}, "503": map[string]any{"description": "Unavailable"},
		},
	}}

	profileDiff := closedOpenAPIObject([]string{"profileId", "from", "to", "changes", "truncated"}, map[string]any{"profileId": uuidText, "from": ref, "to": ref, "changes": map[string]any{"type": "array", "maxItems": 2048, "items": change}, "truncated": map[string]any{"type": "boolean"}})
	profileParameters := []map[string]any{}
	for _, name := range []string{"profileId", "fromRevisionId", "toRevisionId"} {
		profileParameters = append(profileParameters, map[string]any{"name": name, "in": "path", "required": true, "schema": uuidText})
	}
	for path, description := range map[string]string{mdmProfileDiffPath: "Requires fleet.read. Both records must be visible in the requested profile history. All values are withheld.", mdmProfileDiffValuesPath: "Requires a fresh Owner or Admin session. Values are masked for sensitive or unrecognised settings. Each successful view is audited."} {
		paths[path] = map[string]any{"get": map[string]any{"summary": "Compare two stored profile revisions", "description": description, "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": append(profileParameters, headers...), "responses": map[string]any{
			"200": map[string]any{"description": "Profile setting changes", "content": map[string]any{"application/json": map[string]any{"schema": profileDiff}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Profile or revision not found"}, "503": map[string]any{"description": "Unavailable"},
		}}}
	}
}
