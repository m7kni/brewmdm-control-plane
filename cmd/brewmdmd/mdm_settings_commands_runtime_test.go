package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

// iOS Settings and device commands ship on with MDM (#1566): composed
// whenever MDM is, absent without it, and refused without storage.
func TestMDMSettingsCommandsRuntimeShipsOnWithMDM(t *testing.T) {
	routes, err := newMDMSettingsCommandsRuntime(config.Config{}, nil, nil)
	if err != nil || routes != nil {
		t.Fatalf("without MDM routes=%v err=%v", routes, err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: readyStub{}})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/mdm/enrolments/33333333-3333-4333-8333-333333333333/settings-commands", nil))
	if response.Code != 404 {
		t.Fatalf("route without MDM = %d", response.Code)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	var doc struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &doc) != nil {
		t.Fatalf("OpenAPI status=%d", response.Code)
	}
	if _, ok := doc.Paths["/api/v1/mdm/enrolments/{enrolmentId}/settings-commands"]; ok {
		t.Fatal("OpenAPI without MDM advertises the route")
	}
	if _, err := newMDMSettingsCommandsRuntime(config.Config{MDM: &config.MDMConfig{}}, nil, nil); err == nil {
		t.Fatal("MDM without storage accepted")
	}
	routes, err = newMDMSettingsCommandsRuntime(config.Config{MDM: &config.MDMConfig{}, PublicOrigin: "https://control.example.test"}, &pgxpool.Pool{}, &auth.Store{})
	if err != nil || routes == nil || routes.Service == nil || routes.Sessions == nil || routes.ExpectedOrigin != "https://control.example.test" {
		t.Fatalf("default MDM routes = %#v, %v; want composed", routes, err)
	}
}
