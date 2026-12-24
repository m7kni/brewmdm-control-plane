package httpapi

import (
	"maps"
	"slices"
	"strings"
)

// addBrowserSessionPaths publishes operations that use the console's standard
// read and write checks. Builders opt in so that portal, device and sign-in
// operations keep their own transport rules. addAgentOperationsOpenAPI later
// makes these headers conditional where a bearer credential is accepted.
func addBrowserSessionPaths(document, paths map[string]any) {
	target := document["paths"].(map[string]any)
	for path, value := range paths {
		item := value.(map[string]any)
		for method, value := range item {
			switch method {
			case "get", "put", "post", "delete", "patch":
				op := maps.Clone(value.(map[string]any))
				op["parameters"] = browserSessionParameters(op["parameters"], method != "get")
				item[method] = op
			}
		}
		target[path] = item
	}
}

func browserSiteParameter() map[string]any {
	return map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}
}

func browserOriginParameter() map[string]any {
	return map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Must match the configured origin."}
}

func browserReadHeaderParameters() []map[string]any {
	return []map[string]any{
		browserSiteParameter(),
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
}

func browserSessionHeaders(write bool) []map[string]any {
	headers := append(browserReadHeaderParameters(),
		map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie."},
	)
	if write {
		headers = append(headers, browserOriginParameter())
	}
	return headers
}

func browserSessionParameters(existing any, write bool) any {
	headers := browserSessionHeaders(write)
	// Keep operation-specific descriptions and constraints. Several builders
	// share parameter slices between operations with different methods.
	keep := func(p map[string]any) {
		if p["in"] != "header" {
			return
		}
		name, _ := p["name"].(string)
		headers = slices.DeleteFunc(headers, func(h map[string]any) bool {
			return strings.EqualFold(name, h["name"].(string))
		})
	}
	switch params := existing.(type) {
	case []map[string]any:
		for _, p := range params {
			keep(p)
		}
		return slices.Concat(params, headers)
	case []any:
		params = slices.Clone(params)
		for _, entry := range params {
			p, _ := entry.(map[string]any)
			keep(p)
		}
		for _, h := range headers {
			params = append(params, h)
		}
		return params
	default:
		return headers
	}
}

// These operations advertise bearer credentials in their own builders,
// even before the router adds the shared agent admission description.
func agentOmitsBrowserHeaders(parameters []map[string]any) []map[string]any {
	for i, p := range parameters {
		header := agentHeaderParameter(p)
		if header["x-required-with-browser-session"] == true {
			header["description"] = "Required for browser sessions (omit for an agent credential)."
			parameters[i] = header
		}
	}
	return parameters
}
