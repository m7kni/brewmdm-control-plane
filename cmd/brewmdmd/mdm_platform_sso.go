package main

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

type adePlatformSSORuntime struct {
	pool           *pgxpool.Pool
	preparation    *ade.CredentialPreparation
	verifier       *machineinfo.Verifier
	settings       *runtimesettings.Store
	authentication oidc.HTTPAuthenticationFactory
	host           string
	deviceOrigin   bool
}

func (runtime adePlatformSSORuntime) current(ctx context.Context) (*enrol.ADEPlatformSSO, *oidc.PlatformSSOProvider, error) {
	settings, err := runtime.settings.PlatformSSO(ctx)
	if err != nil || len(settings.Profiles) == 0 {
		return nil, nil, err
	}
	provider := oidc.NewPlatformSSOProvider(runtime.authentication, settings.Tenant, runtime.host)
	if !runtime.deviceOrigin || runtime.authentication == nil || settings.Tenant == uuid.Nil || settings.ProfileURL == "" || settings.ManifestURL == "" {
		gate, err := enrol.NewUnavailableADEPlatformSSO(runtime.pool, runtime.preparation, runtime.verifier, settings.Profiles, runtime.host, provider)
		return gate, nil, err
	}
	gate, err := enrol.NewADEPlatformSSO(runtime.pool, runtime.preparation, runtime.verifier, enrol.PlatformSSOPolicy{
		Profiles: settings.Profiles, Provider: settings.Tenant.String(), ProfileURL: settings.ProfileURL, ManifestURL: settings.ManifestURL,
	}, runtime.host, provider)
	return gate, provider, err
}

func (runtime adePlatformSSORuntime) enrolmentGate(ctx context.Context) (*enrol.ADEPlatformSSO, error) {
	gate, _, err := runtime.current(ctx)
	return gate, err
}

func (runtime adePlatformSSORuntime) browserHandler(callback bool) http.Handler {
	return mdmOperationHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.EqualFold(r.Host, runtime.host) || r.URL.RawPath != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gate, provider, err := runtime.current(r.Context())
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if gate == nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if provider == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if !callback {
			gate.AuthenticationStartHandler().ServeHTTP(w, r)
			return
		}
		provider.Callback(w, r, func(attempt uuid.UUID) bool { return gate.CanCompletePlatformSSO(r, attempt) },
			func(tx pgx.Tx, attempt uuid.UUID) (func(), error) {
				return gate.SettlePlatformSSOInTx(w, r, attempt, tx)
			})
	}))
}
