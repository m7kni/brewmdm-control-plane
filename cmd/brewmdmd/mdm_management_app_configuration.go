package main

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/appsession"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// managementAppConfigurationSource reads what the server puts in the management
// app's managed configuration (#4393): the app named in Settings, the configured
// device origin (never a request header), the organisation name and, per device,
// the app session bootstrap (#4394). With no app named, nothing is delivered. A
// read through tx stays inside the caller's transaction; a nil tx reads through
// the pool.
func managementAppConfigurationSource(settings *runtimesettings.Store, origin string, sessions *appsession.Service) appconfig.ServerSource {
	return func(ctx context.Context, tx pgx.Tx) (appconfig.ServerValues, error) {
		source := within(settings, tx)
		bundle, err := runtimesettings.ManagementAppBundleID.Get(ctx, source)
		if err != nil || bundle == "" {
			return appconfig.ServerValues{}, err
		}
		organisation, err := runtimesettings.OrganisationDisplayName.Get(ctx, source)
		if err != nil {
			return appconfig.ServerValues{}, err
		}
		values := appconfig.NewServerValues(bundle, origin, organisation)
		if sessions != nil {
			values = values.WithBootstrap(sessions)
		}
		return values, nil
	}
}

// newAppSessions builds the management app's session service, or nil without
// the instance key that derives bootstrap values.
func newAppSessions(pool *pgxpool.Pool, manager *brewcrypto.InstanceDEKManager, settings *runtimesettings.Store) (*appsession.Service, error) {
	if manager == nil {
		return nil, nil
	}
	return appsession.NewService(pool, manager, func(ctx context.Context, tx pgx.Tx) (string, error) {
		return runtimesettings.ManagementAppBundleID.Get(ctx, within(settings, tx))
	})
}
