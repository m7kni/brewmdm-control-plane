package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type packageTaxonomyReadsStub struct {
	calls int
	empty bool
}

func (stub *packageTaxonomyReadsStub) ListForOwner(_ context.Context, _ auth.Session, kind, tag string) ([]packagetaxonomy.PackageView, error) {
	stub.calls++
	if stub.empty {
		return nil, nil
	}
	return []packagetaxonomy.PackageView{{PackageRef: packagetaxonomy.PackageRef{Kind: kind, TapKey: "homebrew/core", Token: "postgresql"}, Identity: "homebrew/core/postgresql", Tags: []string{tag}, InstalledDevices: 2}}, nil
}
func (stub *packageTaxonomyReadsStub) TagCountsForOwner(_ context.Context, _ auth.Session) ([]packagetaxonomy.TagCount, error) {
	stub.calls++
	if stub.empty {
		return nil, nil
	}
	return []packagetaxonomy.TagCount{{Tag: "databases", InstalledDevices: 2}}, nil
}

func TestPackageTaxonomyRoutesAuthenticateTagCountsAndFilteredPackageViews(t *testing.T) {
	t.Parallel()
	reads := &packageTaxonomyReadsStub{}
	router := chi.NewRouter()
	if err := MountPackageTaxonomyRoutes(router, PackageTaxonomyRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: "general"}},
		Reads:    reads, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/package-taxonomy/tags", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || reads.calls != 0 {
		t.Fatalf("unauthenticated tags response=%d calls=%d body=%s", response.Code, reads.calls, response.Body.String())
	}

	document := map[string]any{"components": map[string]any{"schemas": map[string]any{}}, "paths": map[string]any{}}
	addPackageTaxonomyOpenAPI(document)
	for _, tc := range []struct {
		name, path, want string
		empty            bool
	}{
		{"packages", "/api/v1/package-taxonomy/packages?kind=formula&tag=databases", `{"items":[{"kind":"formula","tapKey":"homebrew/core","token":"postgresql","identity":"homebrew/core/postgresql","tags":["databases"],"installedDevices":2}]}`, false},
		{"tags", "/api/v1/package-taxonomy/tags", `{"items":[{"tag":"databases","installedDevices":2}]}`, false},
		{"empty packages", "/api/v1/package-taxonomy/packages?kind=formula&tag=databases", `{"items":[]}`, true},
		{"empty tags", "/api/v1/package-taxonomy/tags", `{"items":[]}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads.empty = tc.empty
			previousCalls := reads.calls
			request := httptest.NewRequest(http.MethodGet, tc.path, nil)
			addOwnerWaveTwoCredentials(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK || reads.calls != previousCalls+1 {
				t.Fatalf("response=%d calls=%d body=%s", response.Code, reads.calls-previousCalls, response.Body.String())
			}
			// Compare literal JSON keys rather than decoding into a Go struct,
			// which accepts keys case-insensitively.
			var got, want any
			if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("response = %s; want %s", response.Body.String(), tc.want)
			}
			path, _, _ := strings.Cut(tc.path, "?")
			if err := compilePackageTaxonomyResponseSchema(t, document, path).Validate(got); err != nil {
				t.Errorf("body does not match published schema: %v", err)
			}
		})
	}
}

func compilePackageTaxonomyResponseSchema(t *testing.T, document map[string]any, path string) *jsonschema.Schema {
	t.Helper()
	var schema any = document
	for _, key := range []string{"paths", path, "get", "responses", "200", "content", "application/json", "schema"} {
		object, _ := schema.(map[string]any)
		schema = object[key]
		if schema == nil {
			t.Fatalf("GET %s has no JSON 200 response schema (missing %s)", path, key)
		}
	}
	encoded, err := json.Marshal(map[string]any{"components": document["components"], "allOf": []any{schema}})
	if err != nil {
		t.Fatal(err)
	}
	var root any
	if err := json.Unmarshal(encoded, &root); err != nil {
		t.Fatal(err)
	}
	const resource = "https://example.test/taxonomy-response"
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(resource, root); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile(resource)
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}
