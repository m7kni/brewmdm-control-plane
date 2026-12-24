package main

import (
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
)

// newMDMSetupProgressRuntime mounts the setup task read wherever MDM is. It
// evaluates required software with the composed package catalogue, so it and
// the catalogue's assignment page never disagree.
func newMDMSetupProgressRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, limits adminapi.Limits, catalogue *httpapi.MDMPackageCatalogueRoutesConfig) (*httpapi.MDMSetupProgressRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if sessions == nil || catalogue == nil {
		return nil, errors.New("MDM setup progress needs browser sessions and the package catalogue")
	}
	software, ok := catalogue.Service.(setupprogress.RequiredSoftwareReader)
	if !ok {
		return nil, errors.New("MDM setup progress needs the package catalogue's required software read")
	}
	service, err := setupprogress.NewService(pool, software)
	if err != nil {
		return nil, err
	}
	return &httpapi.MDMSetupProgressRoutesConfig{Sessions: sessions, Service: service, AgentService: service, ExpectedOrigin: process.PublicOrigin, ResponseBytes: limits.ResponseBytes}, nil
}
