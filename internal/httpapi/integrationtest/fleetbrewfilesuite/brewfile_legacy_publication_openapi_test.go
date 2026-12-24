package fleetbrewfilesuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestBrewfileLegacyPublicationServedOpenAPI(t *testing.T) {
	t.Parallel()
	x := newLegacyPublicationHTTPFixture(t)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "legacy-publication-test", Ready: fleetHTTPReady{}, Brewfiles: &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(x.f.h.ApplicationPool()), Service: x.service, ExpectedOrigin: endpointTestOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	rendered := httptest.NewRecorder()
	router.ServeHTTP(rendered, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if rendered.Code != 200 {
		t.Fatalf("served document=%d %s", rendered.Code, rendered.Body.String())
	}
	var document map[string]any
	if err = json.Unmarshal(rendered.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/brewfiles/{brewfileId}/publication-adoption"
	operations := document["paths"].(map[string]any)[path].(map[string]any)
	for _, method := range []string{"get", "post"} {
		op := operations[method].(map[string]any)
		parameters, ok := op["parameters"].([]any)
		if !ok {
			t.Fatalf("%s lacks required path/CSRF parameters", method)
		}
		foundPath, foundCSRF := false, false
		for _, item := range parameters {
			p := item.(map[string]any)
			if p["name"] == "brewfileId" && p["in"] == "path" && p["required"] == true && p["schema"].(map[string]any)["format"] == "uuid" {
				foundPath = true
			}
			if p["name"] == "X-CSRF-Token" && p["in"] == "header" && p["required"] == true {
				foundCSRF = true
			}
		}
		if !foundPath || !foundCSRF {
			t.Fatalf("%s path=%v csrf=%v", method, foundPath, foundCSRF)
		}
	}
	b := x.legacy("Schema legacy", nil, 0)
	response := x.call(http.MethodGet, legacyAdoptionPath(b.ID), "")
	if err = validateLayerResponse(t, document, path, "get", "200", response.Body.Bytes()); err != nil {
		t.Fatalf("real review rejected: %v", err)
	}
	review := x.review(b.ID)
	stale := strings.Replace(legacyAdoptionBody(review), review.SourceDigest, strings.Repeat("0", 64), 1)
	response = x.call(http.MethodPost, legacyAdoptionPath(b.ID), stale)
	if response.Code != 409 {
		t.Fatalf("stale review=%d %s", response.Code, response.Body.String())
	}
	if err = validateLayerResponse(t, document, path, "post", "409", response.Body.Bytes()); err != nil {
		t.Fatalf("real stale conflict rejected by public schema: %v", err)
	}
	if err = validateLayerResponse(t, document, path, "get", "409", response.Body.Bytes()); err != nil {
		t.Fatalf("read unqualified conflict shape rejected: %v", err)
	}
	if err = validateLayerResponse(t, document, path, "post", "409", []byte(`{"error":"code-owned","resourceKey":"managed","sourceRevision":"`+strings.Repeat("a", 40)+`"}`)); err != nil {
		t.Fatalf("ownership conflict rejected: %v", err)
	}
	response = x.call(http.MethodPost, legacyAdoptionPath(b.ID), legacyAdoptionBody(review))
	if response.Code != 201 {
		t.Fatalf("adoption=%d %s", response.Code, response.Body.String())
	}
	if err = validateLayerResponse(t, document, path, "post", "201", response.Body.Bytes()); err != nil {
		t.Fatalf("actual operator receipt rejected: %v", err)
	}
}
