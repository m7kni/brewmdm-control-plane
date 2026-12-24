package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// The editor ships with MDM. Composing it does not open a token or call Apple;
// it can report that no token is stored without mounting token commissioning.
func newADEProfileRuntime(process config.Config, pool *pgxpool.Pool, preparation *ade.CredentialPreparation, sessions *auth.Store, apply *fleetconfig.ApplyService, appender audit.Appender, limits adminapi.Limits, logger *slog.Logger) (*httpapi.ADEProfileRoutesConfig, serviceRunner, error) {
	if process.MDM == nil {
		return nil, idleServiceRunner{}, nil
	}
	custody, err := ade.NewPreparedTokenCustody(pool, preparation)
	if err != nil {
		return nil, nil, err
	}
	store, err := adesync.NewPostgresStore(pool)
	if err != nil {
		return nil, nil, err
	}
	bounds, err := adeprofile.LimitsV1()
	if err != nil {
		return nil, nil, err
	}
	origin := process.MDMDeviceOrigin()
	settings := runtimeSettingsSource(pool)
	service, err := adeprofile.NewService(pool, appender, limits, origin, func(ctx context.Context, tx pgx.Tx) (adesync.ContactDefaults, error) {
		organisation, err := settings.OrganisationInTx(ctx, tx)
		if err != nil {
			return adesync.ContactDefaults{}, err
		}
		return adesync.ContactDefaults{SupportEmailAddress: organisation.SupportEmail, SupportPhoneNumber: organisation.SupportPhone}, nil
	})
	if err != nil {
		return nil, nil, err
	}
	apply.UseADEDefinitions(service)
	connect := newADEProfileConnector(custody, ade.ClientConfig{UserAgent: "BrewMDM ADE profile worker/1", Timeout: 30 * time.Second}, store, origin)
	runner, err := adeprofile.NewRunner(pool, appender, connect, service.Wake(), logger)
	if err != nil {
		return nil, nil, err
	}
	return &httpapi.ADEProfileRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin, Limits: limits, RequestBytes: bounds.RequestBytes}, runner, nil
}

func newADEProfileConnector(custody adeOperatorSource, cfg ade.ClientConfig, store adesync.Store, origin string) adeprofile.Connector {
	return func(ctx context.Context, server string, beforeExchange func(context.Context) error) (adeprofile.Lifecycle, func(), error) {
		if beforeExchange == nil {
			return nil, nil, adeprofile.ErrInvalid
		}
		coordinates, err := custody.Coordinates(ctx)
		if err != nil {
			return nil, nil, err
		}
		account, _, err := custody.AccountMetadata(ctx, coordinates)
		if err != nil {
			return nil, nil, err
		}
		if account.ServerUUID != server {
			return nil, nil, adeprofile.ErrAccountChanged
		}
		// Do not let an import between the account check and client binding
		// move this change to another server or credential generation.
		clientConfig := cfg
		clientConfig.BeforeExchange = beforeExchange
		return newADELifecycleService(ctx, expectedADESource{custody, coordinates}, clientConfig, store, origin)
	}
}
