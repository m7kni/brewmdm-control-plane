package main

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Shared existing fleet snapshot bound; this is not a new protocol limit.
const maximumSnapshotItems = 10_000

func newADEOnboardingRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, preparation *ade.CredentialPreparation) (*httpapi.MDMADEOnboardingRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	limits, err := ade.OnboardingLimitsV1()
	if err != nil {
		return nil, err
	}
	client := ade.ClientConfig{UserAgent: "BrewMDM ADE console/1", Timeout: time.Duration(limits.ProviderSeconds) * time.Second}
	verify := ade.NewOnboardingAccountVerifier(client, func(c ade.ClientConfig, guard func(context.Context) error) ade.ClientConfig {
		c.BeforeExchange = guard
		return c
	})
	service, err := ade.NewOnboardingService(ade.OnboardingConfig{Enabled: true, Pool: pool, Preparation: preparation, VerifyCandidateAccount: verify})
	if err != nil {
		return nil, err
	}
	return &httpapi.MDMADEOnboardingRoutesConfig{Enabled: true, Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin}, nil
}

func newMDMADEReadRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, limits adminapi.Limits, preparation *ade.CredentialPreparation, appender audit.Appender, envelope *brewcrypto.InstanceDEKManager) (*httpapi.ADEReadRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	age, err := adesync.AssignmentObservationAge()
	if err != nil {
		return nil, err
	}
	service, err := aderead.NewService(pool, limits, maximumSnapshotItems, age)
	if err != nil {
		return nil, err
	}
	custody, err := ade.NewPreparedTokenCustody(pool, preparation)
	if err != nil {
		return nil, err
	}
	syncStore, err := adesync.NewPostgresStore(pool)
	if err != nil {
		return nil, err
	}
	runner, err := adesync.NewManualSyncRunner(pool, appender)
	if err != nil {
		return nil, err
	}
	catalogue, err := betaprogramme.NewPostgresCatalogue(pool, envelope)
	if err != nil {
		return nil, err
	}
	manual := newADEManualSync(pool, custody, syncStore, process.MDMDeviceOrigin(), ade.ClientConfig{UserAgent: "BrewMDM ADE console/1", Timeout: 30 * time.Second}, runner, catalogue)
	return &httpapi.ADEReadRoutesConfig{Sessions: sessions, Service: service, ManualSync: manual, ExpectedOrigin: process.PublicOrigin, Limits: limits}, nil
}

func newADEManualSync(pool *pgxpool.Pool, custody adeOperatorSource, syncStore *adesync.PostgresStore, origin string, cfg ade.ClientConfig, runner *adesync.ManualSyncRunner, catalogue *betaprogramme.PostgresCatalogue) func(context.Context, auth.Session) error {
	return func(ctx context.Context, session auth.Session) error {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		owner := func(ctx context.Context) error {
			return store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
				return adesync.RequireManualSyncOwner(ctx, tx, session)
			})
		}
		if err := owner(ctx); err != nil {
			return err
		}
		coordinates, err := custody.Coordinates(ctx)
		if err != nil {
			return ade.ErrCustodyUnavailable
		}
		source := expectedADESource{custody, coordinates}
		clientConfig := cfg
		clientConfig.BeforeExchange = owner
		lifecycle, release, err := newADELifecycleService(ctx, source, clientConfig, syncStore, origin)
		if err != nil {
			return err
		}
		defer release()
		if err := runner.Run(ctx, session, lifecycle); err != nil {
			return err
		}
		// The sync and its audit are already committed. The catalogue lookup
		// is independent, but still belongs to the admitted Owner and connection.
		if catalogue != nil && owner(ctx) == nil {
			refreshBetaCatalogue(ctx, source, clientConfig, catalogue)
		}
		return nil
	}
}

func newADEMinimumRefusalReadRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, limits adminapi.Limits) (*httpapi.OwnerADEMinimumRefusalRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	budget, err := machineinfo.OSVersionBudget()
	if err != nil {
		return nil, err
	}
	service, err := aderefusal.NewReadService(aderefusal.New(pool, budget), config.ProductMacOSMinimumOSVersion)
	if err != nil {
		return nil, err
	}
	service.WithMinimumSource(adeMinimumSource(runtimeSettingsSource(pool)))
	return &httpapi.OwnerADEMinimumRefusalRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin, ResponseBytes: limits.ResponseBytes}, nil
}

// useAppStoreAssignments lets an apply from Git assign the console's apps. Without
// MDM there are none, and the apply refuses them.
func useAppStoreAssignments(apply *fleetconfig.ApplyService, process config.Config, pool *pgxpool.Pool, limits adminapi.Limits) error {
	if process.MDM == nil {
		return nil
	}
	service, err := appsbooks.NewCatalogueService(pool, limits)
	if err != nil {
		return err
	}
	apply.UseAppStoreAssignments(service)
	return nil
}

// The catalogue is a local observation read. Apps and Books location setup
// and its refresh ship on with MDM (#1566); until an Owner registers a
// location there is nothing to refresh.
func newMDMAppsCatalogueRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, limits adminapi.Limits, instanceID string, envelope *brewcrypto.InstanceDEKManager, logger *slog.Logger) (*httpapi.AppsCatalogueRoutesConfig, serviceRunner, error) {
	if process.MDM == nil {
		return nil, idleServiceRunner{}, nil
	}
	service, err := appsbooks.NewCatalogueService(pool, limits)
	if err != nil {
		return nil, nil, err
	}
	routes := &httpapi.AppsCatalogueRoutesConfig{Sessions: sessions, Service: service, Assignments: service, Removals: service, ExpectedOrigin: process.PublicOrigin, Limits: limits}
	instance, err := canonicalid.Read(instanceID)
	if err != nil {
		return nil, nil, err
	}
	setup, err := appsbooks.NewOwnerSetup(appsbooks.CustodyConfig{Enabled: true, Pool: pool, InstanceID: instance, Envelope: envelope}, nil, limits.PageItems)
	if err != nil {
		return nil, nil, err
	}
	routes.Configurations, err = appconfig.New(pool, envelope, limits)
	if err != nil {
		return nil, nil, err
	}
	routes.Registration = setup
	routes.RegistrationLogger = logger
	return routes, periodicMDMDeviceRunner{
		service: setup, cadence: appsbooks.CatalogueRefreshInterval(),
		onError: func(ctx context.Context) {
			if logger != nil {
				logger.WarnContext(ctx, "Apps and Books catalogue refresh unavailable")
			}
		},
	}, nil
}

// The credential alarm read serves recorded expiry alarm claims to the
// console banner; it computes, refreshes and calls nothing.
func newMDMCredentialAlarmReadRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, limits adminapi.Limits, appleBusinessConnected bool) (*httpapi.CredentialAlarmRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	service, err := credentialalarm.NewReadService(pool)
	if err != nil {
		return nil, err
	}
	if !appleBusinessConnected {
		service = service.WithoutAppleBusiness()
	}
	return &httpapi.CredentialAlarmRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin, Limits: limits}, nil
}

func newMDMDeviceRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, limits adminapi.Limits) (*httpapi.MDMDeviceRoutesConfig, serviceRunner, error) {
	if process.MDM == nil {
		return nil, idleServiceRunner{}, nil
	}
	identity := deviceread.ProfileIdentity{
		Identifier: "app.brewmdm.enrollment",
		UUID:       uuid.NewSHA1(uuid.NameSpaceURL, []byte(process.PublicOrigin+"/mdm/profile")).String(),
	}
	service, err := deviceread.NewServiceWithUserEnrolment(pool, identity, maximumSnapshotItems)
	if err != nil {
		return nil, nil, err
	}
	// Correlation must see every matching identity together. Give its periodic
	// snapshot room for 15,000 Macs and retired channels without increasing
	// the console or ADE read limits. Larger snapshots still fail closed.
	const maximumCorrelationItems = 20_000
	reconciler, err := deviceread.NewServiceWithUserEnrolment(pool, identity, maximumCorrelationItems)
	if err != nil {
		return nil, nil, err
	}
	service.WithEnrolmentRuntime(true, true)
	// Lost Mode routes are composed whenever MDM is (newMDMLostModeRuntime).
	service.WithLostModeRuntime(true)
	// Lock, Erase and ClearPasscode routes are composed whenever MDM is
	// (newMDMDestructiveRuntime).
	service.WithDestructiveRuntime(true)
	// Settings commands routes are composed whenever MDM is
	// (newMDMSettingsCommandsRuntime).
	service.WithSettingsCommandsRuntime(true)
	settings := runtimeSettingsSource(pool)
	routes := &httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin, ResponseBytes: limits.ResponseBytes, Limits: limits,
		FleetCertificates: func(ctx context.Context, session auth.Session, filter deviceread.FleetCertificateFilter) (deviceread.FleetCertificatePage, error) {
			return service.FleetCertificates(ctx, session, filter, limits, settings, runtimesettings.CertificateExpiryThreshold)
		},
	}
	return routes, periodicMDMDeviceRunner{service: reconciler, cadence: time.Minute, warning: "MDM device reconciliation failed; retrying next interval"}, nil
}

// This read is independent of the composition flag and never starts a worker.
func newMDMConfigurationReadRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, limits adminapi.Limits) (*httpapi.MDMConfigurationRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	service, err := layerread.NewService(pool, limits.PageItems)
	if err != nil {
		return nil, err
	}
	return &httpapi.MDMConfigurationRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin, ResponseBytes: limits.ResponseBytes}, nil
}

type mdmDeviceReconciler interface{ Reconcile(context.Context) error }

type periodicMDMDeviceRunner struct {
	service mdmDeviceReconciler
	cadence time.Duration
	// onError replaces the default report of a failed pass, which is warning
	// (or a generic message). Neither carries the error text: driver errors
	// can carry row values.
	onError func(context.Context)
	warning string
}

func (runner periodicMDMDeviceRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.service == nil || runner.cadence <= 0 {
		return errors.New("MDM device reconciliation dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return nil
		}
		if err := runner.service.Reconcile(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if runner.onError != nil {
				runner.onError(ctx)
			} else {
				obs.Logger(ctx).WarnContext(ctx, cmp.Or(runner.warning, "MDM reconciliation failed; retrying next interval"))
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
