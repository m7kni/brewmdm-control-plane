package main

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// Setup progress is mounted wherever MDM is, over the composed catalogue.
func TestSetupProgressRuntimeIsOnWithMDM(t *testing.T) {
	t.Parallel()
	pool, sessions, limits := new(pgxpool.Pool), new(auth.Store), adminapi.Limits{ResponseBytes: 1 << 20}
	if routes, err := newMDMSetupProgressRuntime(config.Config{}, pool, sessions, limits, nil); err != nil || routes != nil {
		t.Fatalf("without MDM = %+v %v, want no routes", routes, err)
	}
	process := config.Config{PublicOrigin: "https://console.example.test", MDM: &config.MDMConfig{}}
	if _, err := newMDMSetupProgressRuntime(process, pool, sessions, limits, nil); err == nil {
		t.Fatal("setup progress was composed without a package catalogue")
	}
	catalogue, err := pkgcatalogue.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := newMDMSetupProgressRuntime(process, pool, sessions, limits, &httpapi.MDMPackageCatalogueRoutesConfig{Service: catalogue})
	if err != nil || routes == nil || routes.Service == nil || routes.AgentService == nil || routes.ExpectedOrigin != process.PublicOrigin || routes.ResponseBytes != limits.ResponseBytes {
		t.Fatalf("with MDM = %+v %v", routes, err)
	}
}
