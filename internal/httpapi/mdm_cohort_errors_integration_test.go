package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
)

func TestCohortMissingIDsReturnDocumentedHTTP404(t *testing.T) {
	t.Parallel()
	_, _, _, _, call := cohortHTTPFixture(t)
	missing := uuid.NewString()
	for _, route := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "previews/" + missing, nil},
		{http.MethodPost, "previews/" + missing + "/publish", map[string]string{"overrideReason": ""}},
		{http.MethodGet, "publications/" + missing, nil},
		{http.MethodGet, "publications/" + missing + "/targets", nil},
		{http.MethodPost, "publications/" + missing + "/reconcile", map[string]string{}},
		{http.MethodPost, "previews", cohort.Request{Workloads: []cohort.Proposal{{Workload: cohort.Workload{ID: uuid.NewString(), Kind: cohort.DeclarationWorkload, Roles: []string{"server"}}, SourceID: missing}}}},
	} {
		response := call(route.method, "/api/v1/mdm/cohorts/"+route.path, route.body, true)
		if response.Code != http.StatusNotFound {
			t.Errorf("%s %s: status=%d body=%s", route.method, route.path, response.Code, response.Body.String())
			continue
		}
		var envelope map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		if envelope["error"] != "cohort-not-found" || envelope["cause"] == "" || envelope["requestId"] == "" || envelope["retryable"] != false || len(envelope) != 4 {
			t.Errorf("404 envelope=%v", envelope)
		}
	}
}

func TestCohortOpenAPIErrorCodesMatchHTTPEnvelope(t *testing.T) {
	t.Parallel()
	paths := map[string]any{}
	addMDMCohortOpenAPI(map[string]any{"paths": paths})
	expected := map[string][]string{"400": {"invalid-request", "invalid-cohort-request"}, "404": {"cohort-not-found"}, "409": {"cohort-preview-stale", "cohort-targets-blocked"}, "503": {"cohort-unavailable", "cohort-response-bound"}}
	for path, item := range paths {
		for method, raw := range item.(map[string]any) {
			responses := raw.(map[string]any)["responses"].(map[string]any)
			for status, codes := range expected {
				response, ok := responses[status].(map[string]any)
				if !ok {
					t.Errorf("%s %s missing %s", method, path, status)
					continue
				}
				schema := response["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
				properties := schema["properties"].(map[string]any)
				errorSchema := properties["error"].(map[string]any)
				for _, code := range codes {
					admitted := errorSchema["const"] == code
					if values, ok := errorSchema["enum"].([]string); ok {
						for _, v := range values {
							admitted = admitted || v == code
						}
					}
					if !admitted {
						t.Errorf("%s %s %s rejects emitted code %s: %v", method, path, status, code, errorSchema)
					}
				}
				if len(properties) != 5 || properties["requestId"] == nil || properties["cause"] == nil || properties["retryable"] == nil {
					t.Errorf("lost full error envelope: %v", properties)
				}
			}
		}
	}
}
