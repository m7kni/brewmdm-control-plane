package main

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func newMDMCohortRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, layers *layercompose.Authoring) (*httpapi.MDMCohortRoutesConfig, serviceRunner, error) {
	service, err := cohort.NewService(pool)
	if err != nil {
		return nil, nil, err
	}
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return nil, nil, err
	}
	// #nosec G115 -- CohortLimitsV1 rejects seconds beyond time.Duration's representable range.
	cadence := time.Duration(limits.OperationTimeoutSeconds) * time.Second
	if process.MDM == nil {
		// The movement triggers are instance-wide. This runner has no device
		// reconciler or materializer and never mounts cohort routes.
		// #nosec G115 -- CohortLimitsV1 bounds CleanupItems to int64.
		return nil, periodicMDMDeviceRunner{service: cohortRetentionReconciler{service: service, page: int64(limits.CleanupItems), budget: cadence}, cadence: cadence, warning: "MDM cohort retention failed; retrying next interval"}, nil
	}
	apps, err := appinstall.NewService(pool, process.MDMDeviceOrigin())
	if err != nil {
		return nil, nil, err
	}
	service.WithMaterializer(cohort.Materializer{Profiles: layers, ProfileRouting: profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profileRoutingConfig(process)), Declarations: declarative.NewPostgresEngine(pool, true, process.MDM.AssetOrigin).WithStatusSubscriptionsEnabled(true), Applications: apps})
	return &httpapi.MDMCohortRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin}, periodicMDMDeviceRunner{service: service, cadence: cadence, warning: "MDM cohort reconciliation failed; retrying next interval"}, nil
}

// Only support-store retention runs on an instance without MDM configuration.
type cohortRetentionReconciler struct {
	service *cohort.Service
	page    int64
	budget  time.Duration
}

func (runner cohortRetentionReconciler) Reconcile(ctx context.Context) error {
	budgetCtx, cancel := context.WithTimeout(ctx, runner.budget)
	defer cancel()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if budgetCtx.Err() != nil {
			return nil
		}
		count, err := runner.service.PruneMovements(budgetCtx)
		if err != nil {
			if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) && budgetCtx.Err() != nil {
				return nil
			}
			return err
		}
		if count < runner.page {
			return nil
		}
	}
}
