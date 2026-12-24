package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

const customAttributeDefinitionsFixture = `{"hashRevision":"brewmdm.custom-attribute-definitions/v1","revision":1,"issuedAt":"2026-08-11T12:00:00Z","definitions":[{"definitionId":"018f3f66-2bd9-7b70-8000-000000000001","name":"Owner","valueType":"string"}]}`
const customAttributeValuesFixture = `{"hashRevision":"brewmdm.custom-attribute-values/v1","collectedAt":"2026-08-11T12:01:00Z","values":[{"definitionId":"018f3f66-2bd9-7b70-8000-000000000001","valueType":"string","value":"data only"}]}`

type customAttributeResolverFake struct{}

func (customAttributeResolverFake) Resolve(context.Context, string) ([]byte, error) {
	return []byte(customAttributeDefinitionsFixture), nil
}

type customAttributeReporterFake struct{ raw []byte }

func (f *customAttributeReporterFake) Report(_ context.Context, _ string, raw []byte) error {
	f.raw = append([]byte(nil), raw...)
	return nil
}

func TestAgentCustomAttributeRoutesDeliverDefinitionsAndIngestValues(t *testing.T) {
	t.Parallel()
	reporter := &customAttributeReporterFake{}
	router := chi.NewRouter()
	if err := MountAgentCustomAttributeRoutes(router, AgentCustomAttributeRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Resolver: customAttributeResolverFake{}, Reporter: reporter}); err != nil {
		t.Fatal(err)
	}
	request, _ := agentCatalogueRequest(http.MethodPost, "/api/v1/agent/custom-attributes", []byte(customAttributeValuesFixture))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	// The Mac takes any answer but 200 as a failed report and publishes its whole inventory again.
	if response.Code != http.StatusOK || response.Body.Len() != 0 || string(reporter.raw) != customAttributeValuesFixture {
		t.Fatalf("value ingestion = %d %q", response.Code, reporter.raw)
	}
}

// A Mac sends an empty body and still names a JSON content type.
func TestAgentCustomAttributeDefinitionsAcceptTheMacsEmptyJSONRead(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	if err := MountAgentCustomAttributeRoutes(router, AgentCustomAttributeRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Resolver: customAttributeResolverFake{}, Reporter: &customAttributeReporterFake{}}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, query, body string
		contentTypes      []string
		want              int
	}{
		{"as the Mac sends it", "", "", []string{"application/json"}, http.StatusOK},
		{"without a content type", "", "", nil, http.StatusOK},
		{"with a body", "", "{}", []string{"application/json"}, http.StatusBadRequest},
		{"with a query", "?after=1", "", []string{"application/json"}, http.StatusBadRequest},
		{"with another type", "", "", []string{"text/plain"}, http.StatusBadRequest},
		{"with two types", "", "", []string{"application/json", "application/json"}, http.StatusBadRequest},
	} {
		request, _ := agentCatalogueRequest(http.MethodGet, "/api/v1/agent/custom-attributes"+test.query, []byte(test.body))
		request.Header["Content-Type"] = test.contentTypes
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != test.want || (test.want == http.StatusOK && response.Body.String() != customAttributeDefinitionsFixture) {
			t.Errorf("%s: definitions = %d %q, want %d", test.name, response.Code, response.Body.String(), test.want)
		}
	}
}
