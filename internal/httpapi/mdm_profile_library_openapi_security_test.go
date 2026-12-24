package httpapi

import (
	"reflect"
	"strings"
	"testing"
)

// An agent credential holds the authority to import and replace a library
// profile, so both operations must list it beside the browser session.
func TestMDMProfileLibraryOpenAPIListsAgentCredentials(t *testing.T) {
	t.Parallel()
	document := newOpenAPITestDocument()
	addMDMProfileUploadOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/mdm/profiles", "/api/v1/mdm/profiles/library/{profileId}/revisions"} {
		security := paths[path].(map[string]any)["post"].(map[string]any)["security"].([]map[string]any)
		want := []map[string]any{
			{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}},
			{"AgentCredentialBearer": []string{}},
		}
		if !reflect.DeepEqual(security, want) {
			t.Errorf("%s security = %v, want %v", path, security, want)
		}
		// A bearer request carrying a browser header is refused, so an agent
		// credential must be able to omit every one of them.
		browserOnly := map[string]bool{"Origin": true, "X-CSRF-Token": true, "Sec-Fetch-Site": true, "Sec-Fetch-Mode": true}
		for _, parameter := range paths[path].(map[string]any)["post"].(map[string]any)["parameters"].([]map[string]any) {
			name, _ := parameter["name"].(string)
			if browserOnly[name] {
				delete(browserOnly, name)
				if parameter["required"] != false || !strings.Contains(parameter["description"].(string), "omit for an agent credential") {
					t.Errorf("%s header %s = %v, want optional and omitted for an agent credential", path, name, parameter)
				}
			}
		}
		if len(browserOnly) != 0 {
			t.Errorf("%s lacks browser headers %v", path, browserOnly)
		}
	}
	schemes := document["components"].(map[string]any)["securitySchemes"].(map[string]any)
	if _, ok := schemes["AgentCredentialBearer"]; !ok {
		t.Error("AgentCredentialBearer is not declared by the upload operations that list it")
	}
}
