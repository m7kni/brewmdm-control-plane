package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
)

type licenseRollupReadStub struct{ page packagerollup.LicensePage }

func (stub licenseRollupReadStub) Licenses(_ context.Context, _ auth.Session) (packagerollup.LicensePage, error) {
	return stub.page, nil
}

func TestLicenseRollupRouteRequiresBrowserProofAndPreservesUnknown(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: "general"}
	router := chi.NewRouter()
	if err := MountLicenseRollupRoutes(router, LicenseRollupRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: licenseRollupReadStub{page: packagerollup.LicensePage{Items: []packagerollup.License{{License: nil, Devices: 2, Formulae: 3}}}}, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/inventory/homebrew/licence-rollups", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "{\"items\":[{\"license\":null,\"devices\":2,\"formulae\":3}]}\n" {
		t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/inventory/homebrew/licence-rollups", nil)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("missing browser proof response=%d", response.Code)
	}
}
