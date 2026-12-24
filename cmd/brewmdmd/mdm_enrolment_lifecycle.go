package main

import (
	"errors"
	"net/url"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

func newMDMEnrolmentLifecycleRuntime(process config.Config, pool *pgxpool.Pool, envelope *brewcrypto.InstanceDEKManager, sessions *auth.Store, protocol *httpapi.MDMRoutesConfig, core *adebridge.BridgeCore) (*httpapi.MDMEnrolmentLifecycleRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil || envelope == nil || sessions == nil || protocol == nil || !core.MatchesPool(pool) {
		return nil, errors.New("MDM lifecycle dependencies unavailable")
	}
	// Reuse the authority already loaded for SCEP. No second key load, startup
	// profile, public-certificate file fallback or vendor-signing dependency.
	scep, ok := protocol.SCEP.(*mdmSCEPHandler)
	if !ok || scep == nil || scep.authority == nil || scep.core != core {
		return nil, errors.New("MDM lifecycle signer unavailable")
	}
	authority := scep.authority
	if authority.Certificate == nil || authority.Root == nil || authority.Key == nil {
		return nil, errors.New("MDM lifecycle signer unavailable")
	}
	origin, err := url.Parse(process.MDMDeviceOrigin())
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return nil, errors.New("MDM lifecycle origin invalid")
	}
	endpoint := func(path string) *url.URL { endpointURL := *origin; endpointURL.Path = path; return &endpointURL }
	custody, err := onboarding.NewPostgresCustody(pool, envelope)
	if err != nil {
		return nil, err
	}
	chain := authority.SigningChain()
	service, err := enrolmentlife.NewADE(enrolmentlife.Config{Pool: pool, Audit: audit.NewPostgresAppender(), Custody: custody, Signer: mdmEnrollmentSigner{authority}, SigningChain: chain, CheckInURL: endpoint("/mdm/v1/checkin"), ServerURL: endpoint("/mdm/v1/connect"), SCEPURL: endpoint("/mdm/v1/scep"), Organization: enrolmentOrganisationSource(runtimeSettingsSource(pool))}, core)
	if err != nil {
		return nil, err
	}
	return &httpapi.MDMEnrolmentLifecycleRoutesConfig{Sessions: sessions, Service: service, Links: service, ExpectedOrigin: process.PublicOrigin}, nil
}
