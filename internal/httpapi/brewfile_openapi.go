package httpapi

import adminapi "github.com/m7kni/brewmdm-control-plane/api"

func addBrewfileOpenAPI(document map[string]any, config *BrewfileRoutesConfig) {
	if config == nil {
		return
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return
	}
	addBrewfileLegacyPublicationOpenAPI(document, config)
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(n string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + n} }
	schemas["BrewfileTargetGroupV1"] = closedOpenAPIObject([]string{"groupId", "revision", "priority"}, map[string]any{"groupId": map[string]any{"type": "string", "format": "uuid"}, "revision": map[string]any{"type": "integer", "minimum": 1}, "priority": map[string]any{"type": "integer"}})
	schemas["BrewfileSetV1"] = closedOpenAPIObject([]string{"ownership", "id", "name", "source", "authoritative", "targetGroup", "targetDeviceId", "compiledPolicyRevision", "currentPolicyRevision", "configurationRevision", "createdAt", "updatedAt"}, map[string]any{"ownership": nullableCodeOwnershipSchema(), "id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"}, "source": map[string]any{"type": "string"}, "authoritative": map[string]any{"type": "boolean"}, "targetGroup": map[string]any{"anyOf": []any{ref("BrewfileTargetGroupV1"), map[string]any{"type": "null"}}}, "targetDeviceId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}, "compiledPolicyRevision": map[string]any{"type": []string{"integer", "null"}}, "configurationRevision": map[string]any{"type": "integer", "minimum": 1, "maximum": 9007199254740991, "description": "Saved authored configuration revision, independent of publication and compiled revisions. Supply as expectedConfigurationRevision when revising."}, "currentPolicyRevision": map[string]any{"type": "integer", "minimum": 0, "description": "Current publication revision for this fleet, group, or device selector; zero means it has no publication. Use as expectedRevision, independently of compiledPolicyRevision."}, "createdAt": map[string]any{"type": "string", "format": "date-time"}, "updatedAt": map[string]any{"type": "string", "format": "date-time"}})
	schemas["BrewfileCreateV1"] = closedOpenAPIObject([]string{"name", "source", "authoritative"}, map[string]any{"name": map[string]any{"type": "string", "minLength": 1}, "source": map[string]any{"type": "string", "minLength": 1}, "authoritative": map[string]any{"type": "boolean"}, "targetGroup": ref("BrewfileTargetGroupV1"), "targetDeviceId": map[string]any{"type": "string", "format": "uuid"}})
	createProperties := schemas["BrewfileCreateV1"].(map[string]any)["properties"].(map[string]any)
	reviseProperties := make(map[string]any, len(createProperties)+1)
	for name, property := range createProperties {
		reviseProperties[name] = property
	}
	reviseProperties["expectedConfigurationRevision"] = map[string]any{"type": "integer", "minimum": 1, "maximum": 9007199254740990, "description": "Required saved configuration revision. The successor must remain a safe integer; an exhausted revision cannot be revised. This is not the activation head."}
	schemas["BrewfileReviseV1"] = closedOpenAPIObject([]string{"name", "source", "authoritative", "expectedConfigurationRevision"}, reviseProperties)
	schemas["BrewfileActivationV1"] = closedOpenAPIObject([]string{"expectedRevision"}, map[string]any{"expectedRevision": map[string]any{"type": "integer", "minimum": 0}})
	nullableString := map[string]any{"type": []string{"string", "null"}}
	nullableDateTime := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	schemas["BrewfileHistoryV1"] = closedOpenAPIObject([]string{"endpointId", "policyRevision", "effectiveRevision", "event", "selectorKind", "recordedAt", "applicationState", "applicationReason", "applicationAt", "applicationSeenAt"}, map[string]any{"endpointId": map[string]any{"type": "string", "format": "uuid"}, "policyRevision": map[string]any{"type": "integer", "minimum": 1}, "effectiveRevision": map[string]any{"type": "integer", "minimum": 1}, "event": map[string]any{"type": "string", "enum": []string{"policy-delivered"}}, "selectorKind": map[string]any{"type": "string", "enum": []string{"fleet", "group", "device"}}, "recordedAt": map[string]any{"type": "string", "format": "date-time"}, "applicationState": map[string]any{"type": "string", "enum": []string{"applied", "refused", "failed", "unknown"}}, "applicationReason": nullableString, "applicationAt": nullableDateTime, "applicationSeenAt": nullableDateTime})
	paths["/api/v1/brewfiles"] = map[string]any{"get": waveSixBrowserOperation("List Brewfile policy inputs", nil, closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("BrewfileSetV1")}}), "200"), "post": waveSixBrowserOperation("Create a lossless Brewfile policy input", ref("BrewfileCreateV1"), ref("BrewfileSetV1"), "201")}
	searchItem := closedOpenAPIObject([]string{"id", "name"}, map[string]any{"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"}})
	search := waveSixBrowserOperation("Search Brewfile names and IDs without reading their source. Requires brewfiles.manage in a browser session or a full-access Owner or Admin agent credential.", nil, closedOpenAPIObject([]string{"items", "truncated"}, map[string]any{
		"items": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": searchItem}, "truncated": map[string]any{"type": "boolean"},
	}), "200")
	search["parameters"] = []map[string]any{
		{"name": "search", "in": "query", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": limits.CursorUTF8Bytes}},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
	}
	paths["/api/v1/brewfiles/search"] = map[string]any{"get": search}
	revise := waveSixBrowserOperation("Revise an unmanaged or explicitly suspended Brewfile with a matching saved configuration revision. Preserves publication, compiled revision and delivery; conflicts do not retry automatically. Accepts exactly one of two credential modes. Browser mode: session and CSRF cookies with a matching X-CSRF-Token header and same-origin Origin, Sec-Fetch-Site and Sec-Fetch-Mode headers. Agent mode: an Authorization bearer credential from an agent-operations API token with the brewfiles.manage capability, sent with no cookie, X-CSRF-Token, Origin or Sec-Fetch header. A request that mixes the two, such as an Authorization header beside any browser credential or browser framing header, is refused with 400 before any credential is evaluated. Idempotency-Key headers are refused.", ref("BrewfileReviseV1"), ref("BrewfileSetV1"), "200")
	revise["parameters"] = []map[string]any{
		{"name": "brewfileId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
	}
	paths["/api/v1/brewfiles/{brewfileId}"] = map[string]any{"put": revise}
	paths["/api/v1/brewfiles/{brewfileId}/activate"] = withUUIDPath(map[string]any{"post": waveSixBrowserOperation("Compile and activate a Brewfile through signed policy activation", ref("BrewfileActivationV1"), nil, "200")}, "brewfileId")
	paths["/api/v1/brewfiles/{brewfileId}/history"] = withUUIDPath(map[string]any{"get": waveSixBrowserOperation("List per-device Brewfile policy delivery history", nil, closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("BrewfileHistoryV1")}}), "200")}, "brewfileId")
	addCodeOwnedConflict(paths["/api/v1/brewfiles"].(map[string]any)["post"].(map[string]any))
	activation := paths["/api/v1/brewfiles/{brewfileId}/activate"].(map[string]any)["post"].(map[string]any)
	failure := func(code string, extra map[string]any) map[string]any {
		fields := map[string]any{"error": map[string]any{"type": "string", "const": code}, "cause": map[string]any{"type": "string"}, "retryable": map[string]any{"type": "boolean", "const": false}, "requestId": map[string]any{"type": "string"}}
		names := []string{"error", "cause", "retryable", "requestId"}
		for _, name := range []string{"deviceId", "groups"} {
			if schema, ok := extra[name]; ok {
				names = append(names, name)
				fields[name] = schema
			}
		}
		return closedOpenAPIObject(names, fields)
	}
	revise["responses"].(map[string]any)["409"] = map[string]any{
		"description": "Stale saved configuration revision, raced target, state conflict, or code-owned resource; no source revision is committed",
		"headers":     noStoreOpenAPIHeader(),
		"content":     map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{failure("resource-conflict", nil), failure("invalid-state", nil), codeOwnedConflictSchema()}}}},
	}
	group := closedOpenAPIObject([]string{"id", "name"}, map[string]any{"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"}})
	activation["responses"].(map[string]any)["409"] = map[string]any{
		"description": "Selector conflict, stale activation head, unqualified published contribution, state conflict, or code-owned resource",
		"headers":     map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"type": "string", "const": "no-store"}}},
		"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
			failure("selector-conflict", map[string]any{"deviceId": map[string]any{"type": "string", "format": "uuid"}, "groups": map[string]any{"type": "array", "items": group}}),
			failure("resource-conflict", nil), failure("invalid-state", nil), codeOwnedConflictSchema(),
		}}}},
	}
	addBrowserSessionPaths(document, paths)
}
