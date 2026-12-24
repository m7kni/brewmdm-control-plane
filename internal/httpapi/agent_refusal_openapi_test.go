package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A request can fail before the handler sees it. A report can also return
// the smaller body written by writeReportHTTPError for the same status.
func TestOpenAPIAgentOperationRefusals(t *testing.T) {
	t.Parallel()
	doc := fetchOpenAPIDocument(t, composeFullManifestRouter(t, oidcOnlyManifestConfig(t)))
	for _, tc := range []struct {
		status int
		err    error
	}{
		{http.StatusBadRequest, nil},
		{http.StatusUnauthorized, apitoken.ErrUnauthorized},
		{http.StatusForbidden, apitoken.ErrForbidden},
		{http.StatusConflict, apitoken.ErrBusy},
		{http.StatusServiceUnavailable, apitoken.ErrUnavailable},
	} {
		status := strconv.Itoa(tc.status)
		t.Run(status, func(t *testing.T) {
			w := httptest.NewRecorder()
			if tc.err == nil {
				writeFailure(w, FailureSet{Schema: errInvalidRequest})
			} else {
				writeAgentAdmissionFailure(w, tc.err)
			}
			if w.Code != tc.status {
				t.Fatalf("admission returned %d, want %s", w.Code, status)
			}
			const path = "/api/v1/reports/{type}"
			op := apiReferenceMap(apiReferenceMap(apiReferenceMap(doc["paths"])[path])["get"])
			r := apiReferenceMap(apiReferenceMap(op["responses"])[status])
			schema := apiReferenceResolve(doc, apiReferenceMap(apiReferenceMap(apiReferenceMap(r["content"])["application/json"])["schema"]))
			if len(schema) == 0 {
				t.Fatalf("GET %s has no JSON schema for %s", path, status)
			}
			for _, body := range [][]byte{w.Body.Bytes(), []byte(`{"error":"` + http.StatusText(tc.status) + `"}`)} {
				if err := validateLayerResponse(t, doc, path, "get", status, body); err != nil {
					t.Error(err)
				}
			}
			for _, body := range []string{`{}`, `{"error":false}`, `{"error":"unavailable","retryable":"yes"}`} {
				if validateLayerResponse(t, doc, path, "get", status, []byte(body)) == nil {
					t.Errorf("accepted invalid failure %s", body)
				}
			}
		})
	}
}

func TestOpenAPIAgentRefusalsPreserveSpecialisedResponses(t *testing.T) {
	t.Parallel()
	doc := newOpenAPITestDocument()
	typed := map[string]any{"description": "Specific conflict", "content": map[string]any{"application/json": map[string]any{"schema": ownerErrorBodyOpenAPI("invalid-state")}}}
	untyped := map[string]any{"description": "Invalid selection", "headers": noStoreOpenAPIHeader()}
	shared := map[string]any{"400": untyped, "409": typed}
	op := map[string]any{"responses": shared}
	doc["paths"] = map[string]any{"/example": map[string]any{"get": op, "post": op}}
	addAgentOperationsOpenAPI(doc, map[string]authz.Capability{"GET /example": authz.DeviceApprove})
	get := apiReferenceMap(apiReferenceMap(apiReferenceMap(doc["paths"])["/example"])["get"])
	responses := apiReferenceMap(get["responses"])
	if shared["401"] != nil || untyped["content"] != nil {
		t.Fatal("changed a response shared with a browser-only operation")
	}
	for _, status := range []string{"400", "401", "403", "409", "503"} {
		if apiReferenceMap(responses[status])["content"] == nil {
			t.Errorf("missing credential refusal %s", status)
		}
	}
	bad := apiReferenceMap(responses["400"])
	if bad["description"] != "Invalid selection" || bad["headers"] == nil {
		t.Error("lost the existing description or headers")
	}
	conflict := apiReferenceMap(responses["409"])
	if conflict["description"] != "Specific conflict" || validateLayerResponse(t, doc, "/example", "get", "409", []byte(`{"error":"other"}`)) == nil {
		t.Error("replaced the specialised conflict schema")
	}
}
