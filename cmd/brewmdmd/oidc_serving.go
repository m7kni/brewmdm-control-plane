package main

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

type servingAuthentication struct {
	trust     config.OIDCStartupTrust
	mailQuota config.MailQuotaKey
}

// The no-argument command has exactly one configuration path. Check presence
// before reading values or starting the database and telemetry lifecycle.
func loadServingConfiguration(lookup config.LookupEnv) (config.Config, servingAuthentication, error) {
	if err := config.RefuseRetiredHumanAuthentication(lookup); err != nil {
		return config.Config{}, servingAuthentication{}, err
	}
	process, err := config.LoadOperational(lookup)
	if err != nil {
		return config.Config{}, servingAuthentication{}, err
	}
	trust, err := config.LoadServingOIDCTrust(lookup, process.PublicOrigin)
	if err != nil {
		return config.Config{}, servingAuthentication{}, err
	}
	if _, err := oidc.NewStartupTrust(trust); err != nil {
		return config.Config{}, servingAuthentication{}, err
	}
	mailQuota, err := config.LoadMailQuotaKey(lookup)
	if err != nil {
		return config.Config{}, servingAuthentication{}, err
	}
	return process, servingAuthentication{trust: trust, mailQuota: mailQuota}, nil
}

func servingProviderClient() *http.Client {
	return &http.Client{Transport: obs.OutboundTransport(http.DefaultTransport), Timeout: oidc.DefaultLimits().ProviderRequestTimeout}
}

func newServingRouter(routes httpapi.RouterConfig, services oidcOnlyServices) (http.Handler, error) {
	if services.oidc == nil || !services.oidc.StartupBound() || services.oidc.Admission == nil || services.quota == nil ||
		services.maintenanceHealth == nil || routes.BrowserSessions == nil {
		return nil, errors.New("startup-bound OIDC serving routes are unavailable")
	}
	routes.OIDCSessionAuthority = true
	// Every serving router narrows device-group scoped people (#2927).
	routes.DeviceGroupScopes = routes.BrowserSessions
	routes.OIDC = services.oidc
	routes.Quota = services.quota
	routes.Maintenance = services.maintenanceHealth
	if routes.AccessLifecycle != nil {
		if services.customRoles == nil {
			return nil, errors.New("custom role service is unavailable")
		}
		lifecycle := *routes.AccessLifecycle
		lifecycle.CustomRoles = services.customRoles
		routes.AccessLifecycle = &lifecycle
	}
	return httpapi.NewRouter(routes)
}

// The escrow policy remains in config. Reveals use the caller's current OIDC
// step-up window, not a separate local assertion ceremony.
func newOIDCFileVaultRevealRuntime(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager) (*httpapi.MDMFileVaultRevealRoutesConfig, error) {
	if process.MDM == nil || !process.MDM.FileVaultEscrowEnabled {
		return nil, nil
	}
	if pool == nil || custody == nil {
		return nil, errors.New("MDM FileVault reveal storage unavailable")
	}
	return &httpapi.MDMFileVaultRevealRoutesConfig{
		Service:        filevault.NewRevealService(pool, custody),
		ExpectedOrigin: process.PublicOrigin,
	}, nil
}
