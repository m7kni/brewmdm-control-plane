package httpapi

import "testing"

func TestWave67MountedFeatureOpenAPIIsConditional(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addOnboardingOpenAPI(document, nil)
	addAdvisoryHealthOpenAPI(document, nil)
	paths := document["paths"].(map[string]any)
	if len(paths) != 0 {
		t.Fatalf("disabled feature paths = %#v", paths)
	}

	addOnboardingOpenAPI(document, &OnboardingRoutesConfig{})
	addAdvisoryHealthOpenAPI(document, &AdvisoryHealthRoutesConfig{})
	for _, path := range []string{"/api/v1/onboarding", "/api/v1/onboarding/dismiss", "/api/v1/advisory/health"} {
		if paths[path] == nil {
			t.Errorf("OpenAPI omits %s", path)
		}
	}
}

func TestWave67BrowserReadOpenAPIRequiresFetchMetadataWithoutMutationHeaders(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addAuditExportOpenAPI(document, &AuditExportRoutesConfig{}, false)
	paths := document["paths"].(map[string]any)

	for _, path := range []string{"/api/v1/audit-events/exports", "/api/v1/audit-events/exports/{artifactID}", "/api/v1/audit-events/export-event-types"} {
		operation := paths[path].(map[string]any)["get"].(map[string]any)
		parameters := map[string]bool{}
		for _, parameter := range operation["parameters"].([]map[string]any) {
			parameters[parameter["name"].(string)] = parameter["required"] == true
		}
		for _, required := range []string{"Sec-Fetch-Site", "Sec-Fetch-Mode"} {
			if !parameters[required] {
				t.Errorf("%s omits required %s", path, required)
			}
		}
		for _, forbidden := range []string{"X-CSRF-Token", "Content-Type"} {
			if _, present := parameters[forbidden]; present {
				t.Errorf("%s advertises mutation header %s", path, forbidden)
			}
		}
	}
}
