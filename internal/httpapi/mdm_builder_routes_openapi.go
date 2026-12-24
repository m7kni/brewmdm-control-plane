package httpapi

// addMDMBuilderOpenAPI documents the frozen builder reads. Member sets match
// schema.BuilderCatalogue and schema.BuilderDescriptor; the route test proves a
// live response validates against them.
func addMDMBuilderOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	text := map[string]any{"type": "string"}
	flag := map[string]any{"type": "boolean"}
	texts := map[string]any{"type": "array", "items": text}
	support := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"OS"}, "properties": map[string]any{
		"OS": text, "Introduced": text, "Deprecated": text, "Removed": text, "DeviceChannel": flag, "UserChannel": flag, "UserEnrollmentMode": text,
		"AllowedEnrollments": texts, "AllowedScopes": texts, "Supervised": flag, "RequiresADE": flag, "SharedIPadMode": text,
		"SharedIPadDeviceChannel": flag, "SharedIPadUserChannel": flag, "SharedIPadAllowedScopes": texts,
	}}
	supports := map[string]any{"type": "array", "items": support}
	replacement := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"payloadType"}, "properties": map[string]any{"payloadType": text, "key": text}}
	family := map[string]any{"type": "string", "enum": []string{"declaration", "profile"}}
	class := map[string]any{"type": "string", "enum": []string{"configuration", "activation", "asset", "management", "profile"}}
	format := map[string]any{"const": "brewmdm.mdm-builder/v1"}
	field := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"path", "wireKey", "title", "help", "valueType", "required", "support"}, "properties": map[string]any{
		"path": text, "wireKey": text, "title": text, "help": text, "valueType": text, "required": flag, "arrayItem": flag,
		"default": text, "range": texts, "minimum": text, "maximum": text, "support": supports, "replacement": replacement, "recursesTo": text,
	}}
	typeCommon := func(extraRequired string, extra map[string]any) map[string]any {
		properties := map[string]any{"family": family, "schema": text, "payloadType": text, "class": class, "group": text, "title": text, "help": text, "support": supports, "replacement": replacement}
		for key, value := range extra {
			properties[key] = value
		}
		return map[string]any{"type": "object", "additionalProperties": false, "required": []string{"family", "schema", "payloadType", "class", "group", "title", "help", "support", extraRequired}, "properties": properties}
	}
	summary := typeCommon("fieldCount", map[string]any{"fieldCount": map[string]any{"type": "integer", "minimum": 0}})
	full := typeCommon("fields", map[string]any{"fields": map[string]any{"type": "array", "items": field}})
	catalogue := closedOpenAPIObject([]string{"format", "appleRevision", "types"}, map[string]any{"format": format, "appleRevision": text, "types": map[string]any{"type": "array", "items": summary}})
	descriptor := closedOpenAPIObject([]string{"format", "appleRevision", "type"}, map[string]any{"format": format, "appleRevision": text, "type": full})
	headers := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	failures := map[string]any{"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable; no partial catalogue is substituted"}}
	responses := func(description string, schema map[string]any, extra map[string]any) map[string]any {
		result := map[string]any{"200": map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}}
		for key, value := range failures {
			result[key] = value
		}
		for key, value := range extra {
			result[key] = value
		}
		return result
	}
	const authority = "Requires the existing fleet.read capability (owner, admin, operator and auditor). Generated from the pinned Apple schema revision; the save routes and server-side validation remain the only authority on what may be stored or sent. Frozen contract brewmdm.mdm-builder/v1."
	paths[mdmBuilderTypesPath] = map[string]any{"get": map[string]any{
		"summary": "List every declaration and profile payload type the configuration builder can author", "description": authority,
		"security": security, "parameters": headers, "responses": responses("Every generated type, without its keys", catalogue, nil),
	}}
	pathParameters := append([]map[string]any{
		{"name": "family", "in": "path", "required": true, "schema": family},
		{"name": "schema", "in": "path", "required": true, "description": "Apple schema file stem, unescaped, for example com.apple.MCX(EnergySaver)", "schema": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9][A-Za-z0-9._()-]{0,127}$`}},
	}, headers...)
	paths[mdmBuilderDescriptorPath] = map[string]any{"get": map[string]any{
		"summary": "Read one generated type with every key and its per-platform support", "description": authority,
		"security": security, "parameters": pathParameters, "responses": responses("One generated type", descriptor, map[string]any{"404": map[string]any{"description": "No such type in the pinned schema"}}),
	}}
	addMDMBuilderLibraryOpenAPI(document)
	addMDMBuilderDiffValuesOpenAPI(document)
}
