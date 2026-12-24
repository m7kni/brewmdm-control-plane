package httpapi

import "testing"

func TestMirrorMaterializationOpenAPIMatchesRouteContract(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addMirrorMaterializationOpenAPI(document)
	paths := document["paths"].(map[string]any)

	ownerOperations := []struct {
		path       string
		parameters []string
		statuses   []string
	}{
		{path: "/api/v1/homebrew-mirror-materialiser-credentials", parameters: []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"}, statuses: []string{"201", "400", "401", "503"}},
		{path: "/api/v1/homebrew-mirror-materialiser-credentials/{credentialId}/revoke", parameters: []string{"credentialId", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"}, statuses: []string{"204", "400", "401", "409", "503"}},
		{path: "/api/v1/homebrew-mirror-materialisation-jobs", parameters: []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"}, statuses: []string{"201", "400", "401", "409", "503"}},
	}
	for _, expected := range ownerOperations {
		operation := paths[expected.path].(map[string]any)["post"].(map[string]any)
		assertOpenAPIOperationParameters(t, operation, expected.parameters)
		assertOpenAPIResponseStatuses(t, operation, expected.statuses)
	}

	for _, expected := range []struct {
		path     string
		statuses []string
	}{
		{path: "/api/v1/homebrew-mirror-materialisation-jobs/claim", statuses: []string{"200", "400", "401", "409", "503"}},
		{path: "/api/v1/homebrew-mirror-materialisations", statuses: []string{"201", "400", "401", "409", "503"}},
		{path: "/api/v1/homebrew-mirror-pins", statuses: []string{"200", "400", "401", "503"}},
		{path: "/agent/v1/homebrew-mirror-artefact-offers", statuses: []string{"200", "400", "401", "409", "503"}},
		{path: "/agent/v1/homebrew-mirror-artefact-admissions", statuses: []string{"204", "400", "401", "409", "503"}},
		{path: "/agent/v1/homebrew-mirror-artefact-admission-grants", statuses: []string{"200", "400", "401", "409", "503"}},
	} {
		operation := paths[expected.path].(map[string]any)["post"].(map[string]any)
		assertOpenAPIResponseStatuses(t, operation, expected.statuses)
	}
}
