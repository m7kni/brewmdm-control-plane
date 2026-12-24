package httpapi

func addBrewfileLegacyPublicationOpenAPI(document map[string]any, config *BrewfileRoutesConfig) {
	if config == nil {
		return
	}
	if _, ok := config.Service.(brewfileLegacyPublicationService); !ok {
		return
	}
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	revision := func() map[string]any {
		return map[string]any{"type": "integer", "minimum": 1, "maximum": 9007199254740991}
	}
	digest := func() map[string]any { return map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"} }
	fields := map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"}, "source": map[string]any{"type": "string"}, "sourceDigest": digest(), "authoritative": map[string]any{"type": "boolean"}, "configurationRevision": revision(), "observedLegacyPolicyRevision": revision(), "fleetSelectorWitness": map[string]any{"type": "string", "enum": []string{"stored-contribution", "current-fleet-head"}},
	}
	names := []string{"id", "name", "source", "sourceDigest", "authoritative", "configurationRevision", "observedLegacyPolicyRevision", "fleetSelectorWitness"}
	schemas["BrewfileLegacyPublicationReviewV1"] = closedOpenAPIObject(names, fields)
	receiptFields := map[string]any{}
	for key, value := range fields {
		receiptFields[key] = value
	}
	for _, name := range []string{"reviewedByUserId", "reviewedSessionId"} {
		receiptFields[name] = map[string]any{"type": "string", "format": "uuid"}
	}
	receiptFields["reviewedAt"] = map[string]any{"type": "string", "format": "date-time"}
	receiptNames := append(append([]string{}, names...), "reviewedByUserId", "reviewedSessionId", "reviewedAt")
	schemas["BrewfileLegacyPublicationAdoptionV1"] = closedOpenAPIObject(receiptNames, receiptFields)
	schemas["BrewfileLegacyPublicationAdoptV1"] = closedOpenAPIObject([]string{"expectedConfigurationRevision", "observedLegacyPolicyRevision", "sourceDigest", "reviewed"}, map[string]any{"expectedConfigurationRevision": revision(), "observedLegacyPolicyRevision": revision(), "sourceDigest": digest(), "reviewed": map[string]any{"type": "boolean", "const": true}})
	read := waveSixBrowserOperation("Review exact current source for a positively witnessed legacy fleet publication", nil, ref("BrewfileLegacyPublicationReviewV1"), "200")
	write := waveSixBrowserOperation("Record operator adoption of prospective declarations without publishing policy", ref("BrewfileLegacyPublicationAdoptV1"), ref("BrewfileLegacyPublicationAdoptionV1"), "201")
	for _, operation := range []map[string]any{read, write} {
		operation["parameters"] = []map[string]any{
			{"name": "brewfileId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		}
		operation["description"] = "Browser session and double-submit CSRF are required, including on GET. Idempotency-Key is refused. Only positively witnessed fleet legacy publications are supported; unknown historical selectors remain refused. Adoption records prospective authority without publishing policy."
		operation["responses"].(map[string]any)["409"] = map[string]any{
			"description": "Stale review, already adopted source, or unqualified historical selector",
			"headers":     map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"type": "string", "const": "no-store"}}},
			"content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
				"error": map[string]any{"type": "string", "const": "resource-conflict"}, "cause": map[string]any{"type": "string"}, "retryable": map[string]any{"type": "boolean", "const": false}, "requestId": map[string]any{"type": "string"},
			})}},
		}
	}
	addCodeOwnedConflict(write)
	paths["/api/v1/brewfiles/{brewfileId}/publication-adoption"] = map[string]any{"get": read, "post": write}
	addBrowserSessionPaths(document, paths)
}
