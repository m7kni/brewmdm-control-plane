package httpapi

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
)

// manifestReadScopeTokens turns the manifest's placeholder token service into
// one with read scopes enabled, so the full composition admits and documents them.
type manifestReadScopeTokens struct{ APITokenBrowserService }

func (manifestReadScopeTokens) AdmitAgent(context.Context, string, string) (apitoken.Actor, error) {
	panic("manifest placeholder is never called")
}

func (manifestReadScopeTokens) AdmitGrantedAgent(context.Context, string, string, apitoken.Scope) (apitoken.Actor, error) {
	panic("manifest placeholder is never called")
}

func (manifestReadScopeTokens) AdmitRead(context.Context, string, apitoken.Scope, string) (apitoken.Actor, error) {
	panic("manifest placeholder is never called")
}

func (manifestReadScopeTokens) ReadScopesEnabled() bool { return true }

func (manifestReadScopeTokens) LiveReadScopes(context.Context, string) ([]apitoken.Scope, error) {
	return nil, apitoken.ErrUnauthorized
}

func (manifestReadScopeTokens) AdmitExactRead(context.Context, string, apitoken.Scope) (apitoken.Actor, error) {
	return apitoken.Actor{}, apitoken.ErrUnauthorized
}

// assertFullCompositionReadRoutes composes every route family the production
// router mounts, with read scopes enabled, and requires that the routes which
// accept a read scope, and the routes the served OpenAPI document marks, are
// exactly the independent table. A newly wrapped route fails here.
func assertFullCompositionReadRoutes(t *testing.T) {
	t.Helper()
	handler := composeFullManifestRouter(t, fullManifestRouterConfig(t))
	mounted := map[string]string{}
	if err := chi.Walk(handler.(chi.Routes), func(method, pattern string, h http.Handler, _ ...func(http.Handler) http.Handler) error {
		if op, ok := h.(registeredReadScopeOperation); ok {
			mounted[method+" "+pattern] = string(op.readScope())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for route, scope := range readScopeTable {
		want[route] = string(scope)
	}
	if !maps.Equal(mounted, want) {
		t.Fatalf("full composition mounts read-scoped routes %v, want exactly %v", mounted, want)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://manifest.example.test/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("openapi = %d", response.Code)
	}
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	documented := map[string]string{}
	for path, item := range document["paths"].(map[string]any) {
		for method, raw := range item.(map[string]any) {
			operation, _ := raw.(map[string]any)
			if scope, ok := operation["x-brewmdm-required-token-scope"].(string); ok && !strings.HasPrefix(scope, "fleet-config:") {
				documented[strings.ToUpper(method)+" "+path] = scope
			}
		}
	}
	if !maps.Equal(documented, want) {
		t.Fatalf("full composition documents read scopes on %v, want exactly %v", documented, want)
	}
	listed, ok := document["x-brewmdm-read-scope-operations"].(map[string]any)
	if !ok || len(listed) != len(want) {
		t.Fatalf("read-scope operation map = %v, want exactly %v", listed, want)
	}
	for route, scope := range want {
		if got := listed[route]; got != scope {
			t.Errorf("read-scope operation %s = %v, want %s", route, got, scope)
		}
	}
	mint, _ := json.Marshal(document["paths"].(map[string]any)["/api/v1/access/api-tokens"])
	if !strings.Contains(string(mint), "fleet:read") || !strings.Contains(string(mint), "vulnerabilities:read") {
		t.Fatalf("mint request schema lacks the read scopes: %s", mint)
	}
}

func TestReadScopedRoutesAreExactlyTheTableInTheFullComposition(t *testing.T) {
	t.Parallel()
	assertFullCompositionReadRoutes(t)
}
