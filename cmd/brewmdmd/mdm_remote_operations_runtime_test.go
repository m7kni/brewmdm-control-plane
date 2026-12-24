package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

// Remote operations ship on with MDM (#1566): composed whenever MDM is, absent
// without it, and refused rather than half-composed without storage.
func TestMDMRemoteOperationsRuntimeShipsOnWithMDM(t *testing.T) {
	routes, err := newMDMRemoteOperationsRuntime(config.Config{}, nil, nil)
	if err != nil || routes != nil {
		t.Fatalf("without MDM routes=%v err=%v", routes, err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: readyStub{}, MDMRemoteOperations: routes})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/mdm/enrolments/33333333-3333-4333-8333-333333333333/remote-operations", nil))
	if response.Code != 404 {
		t.Fatalf("route without MDM = %d", response.Code)
	}
	if _, err := newMDMRemoteOperationsRuntime(config.Config{MDM: &config.MDMConfig{}}, nil, nil); err == nil {
		t.Fatal("MDM without storage accepted")
	}
	routes, err = newMDMRemoteOperationsRuntime(config.Config{MDM: &config.MDMConfig{}, PublicOrigin: "https://control.example.test"}, &pgxpool.Pool{}, &auth.Store{})
	if err != nil || routes == nil || routes.Service == nil || routes.Sessions == nil || routes.ExpectedOrigin != "https://control.example.test" {
		t.Fatalf("default MDM routes = %#v, %v; want composed", routes, err)
	}
}
