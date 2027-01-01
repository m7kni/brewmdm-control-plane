package httpapi

func addPackageTaxonomyOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	stringArray := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	section := closedOpenAPIObject([]string{"allowed", "required", "prohibited"}, map[string]any{
		"allowed": stringArray, "required": stringArray, "prohibited": stringArray,
	})
	schemas["PackageTaxonomyTermSectionV1"] = section
	schemas["PackageTaxonomyPolicyTermsV1"] = closedOpenAPIObject([]string{"formulae", "casks"}, map[string]any{
		"formulae": map[string]any{"$ref": "#/components/schemas/PackageTaxonomyTermSectionV1"},
		"casks":    map[string]any{"$ref": "#/components/schemas/PackageTaxonomyTermSectionV1"},
	})
	installedDevices := map[string]any{"type": "integer", "minimum": 0}
	schemas["PackageTaxonomyTagCountV1"] = closedOpenAPIObject([]string{"tag", "installedDevices"}, map[string]any{
		"tag":              map[string]any{"type": "string"},
		"installedDevices": installedDevices,
	})
	packageView := closedOpenAPIObject([]string{"kind", "tapKey", "token", "identity", "tags", "installedDevices"}, map[string]any{
		"kind":             map[string]any{"enum": []string{"formula", "cask"}},
		"tapKey":           map[string]any{"type": "string"},
		"token":            map[string]any{"type": "string"},
		"identity":         map[string]any{"type": "string"},
		"tags":             stringArray,
		"installedDevices": installedDevices,
	})
	browserSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	browserParameters := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	paths["/api/v1/package-taxonomy/tags"] = map[string]any{"get": map[string]any{
		"summary": "List package categories with installed-device counts", "security": browserSecurity, "parameters": browserParameters,
		"responses": packageTaxonomyReadResponses("Category counts", map[string]any{"$ref": "#/components/schemas/PackageTaxonomyTagCountV1"}),
	}}
	pathParameters := append(append([]map[string]any{}, browserParameters...),
		map[string]any{"name": "kind", "in": "path", "required": true, "schema": map[string]any{"enum": []string{"formula", "cask"}}},
		map[string]any{"name": "identity", "in": "path", "required": true, "description": "Percent-encoded package identity, for example homebrew%2Fcore%2Fopenssl", "schema": map[string]any{"type": "string"}},
	)
	record := closedOpenAPIObject([]string{"kind", "tapKey", "token", "identity", "automaticTags", "tags", "overridden"}, map[string]any{
		"kind":          map[string]any{"enum": []string{"formula", "cask"}},
		"tapKey":        map[string]any{"type": "string"},
		"token":         map[string]any{"type": "string"},
		"identity":      map[string]any{"type": "string"},
		"automaticTags": stringArray,
		"tags":          stringArray,
		"overridden":    map[string]any{"type": "boolean"},
	})
	change := closedOpenAPIObject([]string{"kind", "tapKey", "token", "identity", "before", "tags", "overridden"}, map[string]any{
		"kind":       map[string]any{"enum": []string{"formula", "cask"}},
		"tapKey":     map[string]any{"type": "string"},
		"token":      map[string]any{"type": "string"},
		"identity":   map[string]any{"type": "string"},
		"before":     stringArray,
		"tags":       stringArray,
		"overridden": map[string]any{"type": "boolean"},
	})
	writeResponses := map[string]any{
		"200": map[string]any{"description": "Override changed", "content": map[string]any{"application/json": map[string]any{"schema": change}}},
		"400": map[string]any{"description": "Invalid request"},
		"401": map[string]any{"description": "Unauthorized"},
		"403": map[string]any{"description": "Forbidden: the session lacks fleet.metadata.manage"},
		"404": map[string]any{"description": "Package unknown, or no override to clear"},
	}
	paths["/api/v1/package-taxonomy/packages/{kind}/{identity}"] = map[string]any{"get": map[string]any{
		"summary": "Read one package's automatic and effective categories", "security": browserSecurity, "parameters": pathParameters,
		"responses": map[string]any{
			"200": map[string]any{"description": "Package categories, or null for an installed package with no classified record", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []map[string]any{record, {"type": "null"}}}}}},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"404": map[string]any{"description": "Package unknown"},
		},
	}}
	paths["/api/v1/package-taxonomy/packages/{kind}/{identity}/override"] = map[string]any{
		"put": map[string]any{
			"summary": "Replace a package's categories with an operator correction", "security": browserSecurity, "parameters": pathParameters,
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"tags"}, map[string]any{"tags": stringArray})}}},
			"responses":   writeResponses,
		},
		"delete": map[string]any{
			"summary": "Clear a package's correction so the automatic categories apply again", "security": browserSecurity, "parameters": pathParameters,
			"responses": writeResponses,
		},
	}
	paths["/api/v1/package-taxonomy/packages"] = map[string]any{"get": map[string]any{
		"summary": "List package views filtered by category", "security": browserSecurity,
		"parameters": append(browserParameters,
			map[string]any{"name": "kind", "in": "query", "required": true, "schema": map[string]any{"enum": []string{"formula", "cask"}}},
			map[string]any{"name": "tag", "in": "query", "required": true, "schema": map[string]any{"type": "string"}},
		),
		"responses": packageTaxonomyReadResponses("Filtered packages", packageView),
	}}
	addBrowserSessionPaths(document, paths)
}

func packageTaxonomyReadResponses(description string, itemSchema map[string]any) map[string]any {
	return map[string]any{
		"200": map[string]any{
			"description": description,
			"content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"items"}, map[string]any{
				"items": map[string]any{"type": "array", "items": itemSchema},
			})}},
		},
		"401": map[string]any{"description": "Unauthorized"},
		"403": map[string]any{"description": "Forbidden"},
	}
}
