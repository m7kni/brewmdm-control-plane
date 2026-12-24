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

type packageRollupReadStub struct {
	list func(context.Context, auth.Session, string, string, string, bool, bool, bool) (packagerollup.Page, error)
	read func(context.Context, auth.Session, string, string, bool) (packagerollup.Detail, error)
}

func (stub packageRollupReadStub) List(ctx context.Context, session auth.Session, kind, search, license string, unknownLicense, outdatedOnly, hideDependencies bool) (packagerollup.Page, error) {
	return stub.list(ctx, session, kind, search, license, unknownLicense, outdatedOnly, hideDependencies)
}

func (stub packageRollupReadStub) ListWithVersionSummaries(ctx context.Context, session auth.Session, kind, search, license string, unknownLicense, outdatedOnly, hideDependencies bool) (packagerollup.Page, error) {
	return stub.list(ctx, session, kind, search, license, unknownLicense, outdatedOnly, hideDependencies)
}

func (stub packageRollupReadStub) Read(ctx context.Context, session auth.Session, kind, identity string, outdatedOnly bool) (packagerollup.Detail, error) {
	return stub.read(ctx, session, kind, identity, outdatedOnly)
}

func TestPackageRollupRoutesPassClosedOutdatedDrillThrough(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: "general"}
	listCalled, readCalled := false, false
	reads := packageRollupReadStub{
		list: func(_ context.Context, got auth.Session, kind, search, license string, unknownLicense, outdatedOnly, hideDependencies bool) (packagerollup.Page, error) {
			listCalled = true
			if got != session || kind != "formula" || search != "openssl" || license != "Apache-2.0 OR MIT" || unknownLicense || !outdatedOnly || !hideDependencies {
				t.Fatalf("List() = %#v %q %q %q %t %t %t", got, kind, search, license, unknownLicense, outdatedOnly, hideDependencies)
			}
			return packagerollup.Page{Items: []packagerollup.Package{}}, nil
		},
		read: func(_ context.Context, got auth.Session, kind, identity string, outdatedOnly bool) (packagerollup.Detail, error) {
			readCalled = true
			if got != session || kind != "formula" || identity != "homebrew/core/openssl@3" || !outdatedOnly {
				t.Fatalf("Read() = %#v %q %q %t", got, kind, identity, outdatedOnly)
			}
			return packagerollup.Detail{Kind: kind, Identity: identity, Devices: []packagerollup.Device{}}, nil
		},
	}
	router := chi.NewRouter()
	if err := MountPackageRollupRoutes(router, PackageRollupRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: reads, ExpectedOrigin: "https://control.example.test", QueryUTF8Bytes: 1024, ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/v1/inventory/homebrew/package-rollups?kind=formula&search=openssl&license=Apache-2.0%20OR%20MIT&outdated=true&hideDependencies=true",
		"/api/v1/inventory/homebrew/package-rollups/detail?kind=formula&identity=homebrew%2Fcore%2Fopenssl%403&outdated=true",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		addOwnerWaveTwoCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s response=%d body=%s", path, response.Code, response.Body.String())
		}
	}
	if !listCalled || !readCalled {
		t.Fatalf("called list=%t read=%t", listCalled, readCalled)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/inventory/homebrew/package-rollups?kind=formula&outdated=false", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid filter response=%d body=%s", response.Code, response.Body.String())
	}
}
