package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

func TestRouterMountsEndpointUpdatePackageRoutesAndOpenAPI(t *testing.T) {
	t.Parallel()
	packages := EndpointUpdatePackageRoutesConfig{
		Sessions: endpointUpdatePackageSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{}, errors.New("unexpected browser authorization")
		}),
		Authority: endpointUpdatePackageAuthorityFunc(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "", errors.New("unexpected agent authorization")
		}),
		Service: endpointUpdatePackageServiceStub{
			store: func(context.Context, auth.Session, string, io.Reader) error {
				return errors.New("unexpected package store")
			},
			open: func(context.Context, endpoint.SessionTokenDigest, string) (update.PackageDownload, error) {
				return update.PackageDownload{}, errors.New("unexpected package open")
			},
		},
		ExpectedOrigin: endpointUpdatePackageTestOrigin,
	}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test-release", Ready: waveOneReadinessFunc(func(context.Context) error { return nil }), EndpointUpdatePackages: &packages,
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}

	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodPut, "/api/v1/endpoint-update/packages/33333333-3333-4333-8333-333333333333", nil),
		httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-update/packages/33333333-3333-4333-8333-333333333333", nil),
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
			t.Fatalf("%s %s was not mounted: status=%d body=%q", request.Method, request.URL.Path, response.Code, response.Body.String())
		}
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI status=%d body=%q", response.Code, response.Body.String())
	}
	for _, path := range []string{"/api/v1/endpoint-update/packages/{manifestId}", "/agent/v1/endpoint-update/packages/{manifestId}"} {
		if !containsOpenAPIPath(t, response.Body.Bytes(), path) {
			t.Fatalf("OpenAPI omits %s: %s", path, response.Body.String())
		}
	}
}

func containsOpenAPIPath(t *testing.T, document []byte, path string) bool {
	t.Helper()
	var decoded struct {
		Paths map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	return decoded.Paths[path] != nil
}
