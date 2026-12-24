package httpapi

import (
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

func TestOpenAPIReachableResourceRefusals(t *testing.T) {
	doc := fetchOpenAPIDocument(t, composeFullManifestRouter(t, oidcOnlyManifestConfig(t)))
	response := func(path, method, status string) map[string]any {
		item := apiReferenceMap(apiReferenceMap(doc["paths"])[path])
		return apiReferenceMap(apiReferenceMap(apiReferenceMap(item[method])["responses"])[status])
	}
	for _, path := range []string{"/api/v1/device-groups", "/api/v1/device-groups/rule/options"} {
		if response(path, "get", "404") != nil {
			t.Errorf("GET %s never looks up a group", path)
		}
	}
	rec := httptest.NewRecorder()
	writeDeviceGroupFailure(rec, groups.ErrNotFound)
	const revision = "/api/v1/device-groups/{groupId}/revisions/{revision}"
	if apiReferenceMap(response(revision, "get", "404")["content"])["application/json"] == nil {
		t.Errorf("missing JSON refusal for GET %s 404", revision)
	} else if err := validateLayerResponse(t, doc, revision, "get", "404", rec.Body.Bytes()); err != nil {
		t.Error(err)
	}
	for _, tc := range []struct{ path, method, media string }{
		{"/scim/v2/Groups/{id}", "get", "application/scim+json"},
		{"/api/v1/report-schedules/{scheduleId}", "delete", "application/json"},
		{"/agent/v1/enrollment/claims", "post", "text/plain"},
	} {
		if apiReferenceMap(apiReferenceMap(response(tc.path, tc.method, "404")["content"])[tc.media])["schema"] == nil {
			t.Errorf("missing %s schema for %s %s 404", tc.media, tc.method, tc.path)
		}
	}
}

func TestOpenAPIOperatorResultsAndConfiguration(t *testing.T) {
	config := oidcOnlyManifestConfig(t)
	doc := fetchOpenAPIDocument(t, composeFullManifestRouter(t, config))
	const status = "/api/v1/mdm/onboarding/status"
	const assignment = "/api/v1/devices/{deviceId}/endpoint-update"
	const curated = "/api/v1/mdm/package-catalogue/items/{itemId}/curated-policy"
	for _, tc := range []struct{ path, valid, invalid string }{
		{status, `{"readAt":"2026-01-01T00:00:00Z","certificate":null,"pending":false}`, `{"readAt":"2026-01-01T00:00:00Z","pending":false}`},
		{assignment, `{"assignment":null}`, `{"assignment":[]}`},
		{curated, `{"policy":"manual","curatedTitleId":null,"policyChangeId":null}`, `{"policy":"manual","curatedTitleId":null,"policyChangeId":42}`},
	} {
		if err := validateLayerResponse(t, doc, tc.path, "get", "200", []byte(tc.valid)); err != nil {
			t.Errorf("GET %s rejected a valid result: %v", tc.path, err)
		}
		if err := validateLayerResponse(t, doc, tc.path, "get", "200", []byte(tc.invalid)); err == nil {
			t.Errorf("GET %s accepted %s", tc.path, tc.invalid)
		}
	}
	paths := apiReferenceMap(doc["paths"])
	rotation := apiReferenceMap(apiReferenceMap(paths["/api/v1/scim/credentials/rotate"])["post"])
	if rotation == nil || rotation["x-agent-credential-capability"] != nil {
		t.Error("SCIM bearer rotation must be published for browser sessions only")
	}
	config.MDMOnboarding = nil
	config.ExternalDeviceMetadata = nil
	config.CommandAnalyticsReads = nil
	disabled := apiReferenceMap(fetchOpenAPIDocument(t, composeFullManifestRouter(t, config))["paths"])
	for _, path := range []string{status, "/api/v1/mdm/onboarding/start", "/api/v1/external-device-metadata/providers", "/api/v1/command-analytics/fleet"} {
		if paths[path] == nil || disabled[path] != nil {
			t.Errorf("publication of %s must follow its router dependency", path)
		}
	}
}

func TestOpenAPIMCPBadRequestBodies(t *testing.T) {
	doc := fetchOpenAPIDocument(t, composeFullManifestRouter(t, oidcOnlyManifestConfig(t)))
	transport, rpc := httptest.NewRecorder(), httptest.NewRecorder()
	writeFailure(transport, FailureSet{Schema: errInvalidRequest})
	writeMCPError(rpc, 400, nil, -32700, "Parse error")
	validate := func(body []byte) error {
		return validateLayerResponse(t, doc, "/api/v1/mcp", "post", "400", body)
	}
	for _, rec := range []*httptest.ResponseRecorder{transport, rpc} {
		if err := validate(rec.Body.Bytes()); err != nil {
			t.Errorf("rejected %s: %v", rec.Body, err)
		}
	}
	if validate([]byte(`{"error":{}}`)) == nil {
		t.Error("accepted a malformed RPC error")
	}
}
