package main

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// mdmProfileRoutingMaxBackoffTicks bounds the wait after repeated failed
// reconciles to thirty one-second ticks.
const mdmProfileRoutingMaxBackoffTicks = 30

// promptGroupEvaluation is what the held-release sweep calls when a device
// waits at Setup Assistant only for the group rules; nil prompts nothing.
func newMDMProfileRoutingRuntime(process config.Config, pool *pgxpool.Pool, promptGroupEvaluation func()) (serviceRunner, error) {
	if process.MDM == nil {
		return idleServiceRunner{}, nil
	}
	if pool == nil {
		return nil, errors.New("MDM profile routing storage unavailable")
	}
	store := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profileRoutingConfig(process))
	if store == nil {
		return nil, errors.New("MDM profile routing unavailable")
	}
	sweeper := checkin.NewHeldReleaseSweeper(pool, true, true).WithEnabledSource(adeAutomaticReleaseSource(runtimeSettingsSource(pool))).WithGroupEvaluationPrompt(promptGroupEvaluation)
	return periodicMDMProfileRoutingRunner{store: adeReleaseReconciler{store, sweeper}, cadence: time.Second}, nil
}

type profileRoutingReconciler interface{ Reconcile(context.Context) error }

type periodicMDMProfileRoutingRunner struct {
	store   profileRoutingReconciler
	cadence time.Duration
}

func (runner periodicMDMProfileRoutingRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.store == nil || runner.cadence <= 0 {
		return errors.New("MDM profile routing dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	backoff := obs.NewWorkerBackoff(mdmProfileRoutingMaxBackoffTicks)
	for {
		tick := obs.StartWorkerTick(ctx, obs.WorkerMDMProfileReconcile)
		err := runner.store.Reconcile(ctx)
		if ctx.Err() != nil {
			return nil
		}
		switch {
		case err == nil:
			backoff.Succeeded()
		case mdm.IsTargetDeferred(err):
			tick.Failed(obs.WorkerCauseTaskFailed)
			obs.Logger(ctx).WarnContext(ctx, "MDM Setup Assistant release deferred for an enrolment")
			backoff.Succeeded()
		case profiles.IsReconcileDeferred(err):
			tick.Failed(obs.WorkerCauseTaskFailed)
			obs.Logger(ctx).WarnContext(ctx, "MDM profile reconcile deferred assignment")
			backoff.Succeeded()
		default:
			// A fixed message: driver errors can carry row values.
			tick.Failed(obs.WorkerCauseUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "MDM profile reconcile failed; retrying next tick")
			backoff.Failed()
		}
		if ctx.Err() != nil {
			return nil
		}
		if !backoff.Wait(ctx, ticker.C) {
			return nil
		}
	}
}

// newDefinitionRollout gives the patcher rollout the profile store that serves
// devices, so its profiles take the same locks, commands and observations.
func newDefinitionRollout(process config.Config, pool *pgxpool.Pool, catalogue *pkgcatalogue.Service) (serviceRunner, error) {
	if process.MDM == nil || catalogue == nil {
		return idleServiceRunner{}, nil
	}
	store := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profileRoutingConfig(process))
	if store == nil {
		return nil, errors.New("MDM profile routing unavailable")
	}
	return pkgcatalogue.NewDefinitionRollout(catalogue, store)
}
