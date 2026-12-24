package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// The instance DEK manager is the challenge custody: it seals under the
// dedicated service-certificate challenge AAD purpose, never another one.
var _ servicecert.Custody = (*brewcrypto.InstanceDEKManager)(nil)

// The instance DEK manager is also the built-in service CA's issuing key
// custody, under its own AAD purpose (#2948).
var _ servicecert.CACustody = (*brewcrypto.InstanceDEKManager)(nil)

// The built-in CA serves both its owner set-up and its public distribution
// points.
var (
	_ httpapi.OwnerServiceCAService = (*servicecert.BuiltInCA)(nil)
	_ httpapi.ServiceCAPublication  = (*servicecert.BuiltInCA)(nil)
)

// External SCEP service certificates exist whenever MDM is configured: the
// owner routes, the delivery-time InstallProfile materialiser and the renewal
// sweep. Every bound comes from api/service-certificate-limits.v1.json.
func newMDMServiceCertificateRuntime(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, sessions httpapi.OwnerEnrollmentSessions, logger *slog.Logger) (*httpapi.OwnerServiceCertificateRoutesConfig, *servicecert.Service, serviceRunner, error) {
	if process.MDM == nil {
		return nil, nil, idleServiceRunner{}, nil
	}
	if pool == nil || custody == nil || sessions == nil {
		return nil, nil, nil, errors.New("MDM service certificate storage unavailable")
	}
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		return nil, nil, nil, err
	}
	service, err := servicecert.NewService(pool, custody, limits, process.PublicOrigin)
	if err != nil {
		return nil, nil, nil, err
	}
	// The built-in service CA ships on with MDM (#2948): its CRL and issuer
	// URLs live on the origin devices and relying parties reach.
	builtIn, err := servicecert.NewBuiltInCA(pool, custody, limits, process.MDMDeviceOrigin())
	if err != nil {
		return nil, nil, nil, err
	}
	service.UseBuiltInCA(builtIn)
	routes := &httpapi.OwnerServiceCertificateRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin, Limits: limits, BuiltInCA: builtIn}
	return routes, service, observedServiceCertificateRenewalRunner{renewals: service, cadence: time.Minute, logger: logger}, nil
}

type serviceCertificateRenewals interface {
	Reconcile(context.Context) (int, error)
}

// observedServiceCertificateRenewalRunner is servicecert.Runner's sweep loop
// (same cadence, same fixed warning, retried on the next tick) with each sweep
// observed as one worker tick: no renewal due is idle, a renewal is work.
type observedServiceCertificateRenewalRunner struct {
	renewals serviceCertificateRenewals
	cadence  time.Duration
	logger   *slog.Logger
}

func (r observedServiceCertificateRenewalRunner) Run(ctx context.Context) error {
	if r.renewals == nil || r.cadence <= 0 {
		return errors.New("service certificate renewal runner is not configured")
	}
	logger := r.logger
	if logger == nil {
		logger = obs.Logger(ctx)
	}
	ticker := time.NewTicker(r.cadence)
	defer ticker.Stop()
	// A ready tick can win the select even after cancellation.
	for ctx.Err() == nil {
		tick := obs.StartWorkerTick(ctx, obs.WorkerServiceCertificateRenewal)
		renewed, err := r.renewals.Reconcile(ctx)
		switch {
		case err != nil:
			tick.Failed(obs.WorkerCauseUnavailable)
			if ctx.Err() == nil {
				logger.WarnContext(ctx, "service certificate renewal sweep failed")
			}
		case renewed > 0:
			tick.Completed()
		default:
			tick.Idle()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
	return nil
}

// mdmSecretMaterialisers routes the connect queue's delivery-time secrets: a
// service-certificate install and scoped withdrawal to the service-certificate
// materialiser, the two Recovery Lock commands to Recovery Lock custody, the
// FileVault rotation placeholder to FileVault custody, hosted installs to
// the package catalogue, and other secret-bearing requests to the destructive
// materialiser.
func mdmSecretMaterialisers(destructiveMaterialiser *destructive.Materialiser, serviceCertificates *servicecert.Service, recoveryLock *recoverylock.Service, fileVaultRotation *rotation.Materialiser, packages *pkgcatalogue.Service) []mdmcommand.SecretMaterialiser {
	route := mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{}}
	if destructiveMaterialiser != nil {
		route.Default = destructiveMaterialiser
	}
	if serviceCertificates != nil {
		route.ByRequest["InstallProfile"] = serviceCertificates
		route.ByRequest["RemoveProfile"] = serviceCertificates
	}
	if recoveryLock != nil {
		route.ByRequest["SetRecoveryLock"] = recoveryLock
		route.ByRequest["VerifyRecoveryLock"] = recoveryLock
	}
	if fileVaultRotation != nil {
		route.ByRequest[rotation.RequestType] = fileVaultRotation
	}
	if packages != nil {
		route.ByRequest["InstallEnterpriseApplication"] = packages
	}
	if route.Default == nil && len(route.ByRequest) == 0 {
		return nil
	}
	return []mdmcommand.SecretMaterialiser{route}
}
