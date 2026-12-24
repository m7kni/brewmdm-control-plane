package httpapi

import (
	"strings"
	"testing"
)

func TestOpenAPIBrowserSessionHeaders(t *testing.T) {
	for _, bearer := range []bool{false, true} {
		config := oidcOnlyManifestConfig(t)
		if !bearer {
			config.APITokens = nil
		}
		doc := fetchOpenAPIDocument(t, composeFullManifestRouter(t, config))
		paths := apiReferenceMap(doc["paths"])
		for _, tc := range []struct{ method, path, retained string }{
			{"get", "/api/v1/device-groups", "query:cursor"},
			{"post", "/api/v1/device-groups", "header:Idempotency-Key"},
			{"get", "/api/v1/scripts/{scriptId}", "path:scriptId"},
			{"post", "/api/v1/mdm/package-catalogue/items/{itemId}/assignments", "path:itemId"},
		} {
			op := apiReferenceMap(apiReferenceMap(paths[tc.path])[tc.method])
			params := map[string]map[string]any{}
			values, _ := op["parameters"].([]any)
			for _, value := range values {
				p := apiReferenceMap(value)
				key := p["in"].(string) + ":" + p["name"].(string)
				if params[key] != nil {
					t.Errorf("%s %s repeats %s", tc.method, tc.path, key)
				}
				params[key] = p
			}
			wantRequired := !strings.HasPrefix(tc.retained, "query:")
			if p := params[tc.retained]; p == nil || (p["required"] == true) != wantRequired {
				t.Errorf("%s %s changed %s", tc.method, tc.path, tc.retained)
			}
			headers := map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "X-CSRF-Token": ""}
			if tc.method == "post" {
				headers["Origin"] = ""
			} else if params["header:Origin"] != nil {
				t.Errorf("GET %s should not require Origin", tc.path)
			}
			for name, constant := range headers {
				p := params["header:"+name]
				schema := apiReferenceMap(p["schema"])
				if p["required"] != !bearer || (p["x-required-with-browser-session"] == true) != bearer ||
					(constant != "" && schema["const"] != constant) || (constant == "" && schema["type"] != "string") {
					t.Errorf("%s %s bearer=%t: incorrect %s parameter %v", tc.method, tc.path, bearer, name, p)
				}
			}
		}
	}
}

func TestOpenAPIBrowserTransportExceptions(t *testing.T) {
	doc := fetchOpenAPIDocument(t, composeFullManifestRouter(t, oidcOnlyManifestConfig(t)))
	paths := apiReferenceMap(doc["paths"])
	for _, tc := range []struct{ method, path, site, mode, origin string }{
		{"get", "/api/v1/user-enrolment", "same-origin", "cors", ""},
		{"get", "/api/v1/user-enrolment/agent-package", "same-origin", "", ""},
		{"post", "/api/v1/user-enrolment/profile", "same-origin", "cors", "uri"},
		{"post", "/api/v1/user-enrolment/link-profile", "same-origin", "navigate", "null"},
		{"get", "/api/v1/mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/output", "", "", ""},
	} {
		op := apiReferenceMap(apiReferenceMap(paths[tc.path])[tc.method])
		headers := map[string]map[string]any{}
		params, _ := op["parameters"].([]any)
		for _, entry := range params {
			p := apiReferenceMap(entry)
			if p["in"] == "header" && p["required"] == true {
				headers[p["name"].(string)] = apiReferenceMap(p["schema"])
			}
		}
		if op == nil || headers["X-CSRF-Token"] != nil {
			t.Errorf("%s must exist without a mandatory console CSRF header", tc.path)
		}
		for name, want := range map[string]string{"Sec-Fetch-Site": tc.site, "Sec-Fetch-Mode": tc.mode} {
			if (want == "" && headers[name] != nil) || (want != "" && headers[name]["const"] != want) {
				t.Errorf("%s: unexpected %s schema %v", tc.path, name, headers[name])
			}
		}
		origin := headers["Origin"]
		switch tc.origin {
		case "uri":
			if origin["format"] != "uri" {
				t.Errorf("%s needs the configured Origin", tc.path)
			}
		case "null":
			options, _ := origin["oneOf"].([]any)
			if len(options) != 2 || apiReferenceMap(options[0])["format"] != "uri" || apiReferenceMap(options[1])["const"] != "null" {
				t.Errorf("%s accepts the configured Origin or the literal null", tc.path)
			}
		default:
			if origin != nil {
				t.Errorf("%s requires no Origin", tc.path)
			}
		}
	}
}
