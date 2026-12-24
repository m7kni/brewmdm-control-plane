package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel/metric"
)

// Profile layering ships on with MDM (#1566): the composition worker runs
// whenever MDM does.
func newMDMLayerComposerRuntime(process config.Config, pool *pgxpool.Pool, logger *slog.Logger, provider metric.MeterProvider) (serviceRunner, error) {
	if process.MDM == nil {
		return idleServiceRunner{}, nil
	}
	if pool == nil {
		return nil, errors.New("MDM layer composer storage unavailable")
	}
	delivery := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profileRoutingConfig(process))
	worker := layercompose.NewWorkerWithMeterProvider(pool, delivery, nil, logger, provider)
	if worker == nil {
		return nil, errors.New("MDM layer composer unavailable")
	}
	return periodicMDMLayerComposerRunner{worker: worker, cadence: time.Second, logger: logger}, nil
}

// layerComposerWorker reports how many enrolments a tick selected for
// evaluation; zero is an idle tick with no span.
type layerComposerWorker interface {
	TickEvaluations(context.Context) (int, error)
}
type periodicMDMLayerComposerRunner struct {
	worker  layerComposerWorker
	cadence time.Duration
	logger  *slog.Logger
}

func (runner periodicMDMLayerComposerRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.worker == nil || runner.cadence <= 0 {
		return errors.New("MDM layer composer dependencies unavailable")
	}
	if closeable, ok := runner.worker.(interface{ Close() error }); ok {
		defer func() { _ = closeable.Close() }()
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	return runner.runTicks(ctx, func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			return true
		}
	})
}

func (runner periodicMDMLayerComposerRunner) runTicks(ctx context.Context, waitForTick func() bool) error {
	for {
		// The ticker can win the select even when cancellation is ready.
		if ctx.Err() != nil {
			return nil
		}
		tick := obs.StartWorkerTick(ctx, obs.WorkerMDMLayerComposer)
		if evaluated, err := runner.worker.TickEvaluations(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			tick.Failed(obs.WorkerCauseUnavailable)
			if runner.logger != nil {
				runner.logger.ErrorContext(ctx, "MDM layer composer tick failed", "error.class", "unavailable")
			}
		} else if evaluated > 0 {
			tick.Completed()
		} else {
			tick.Idle()
		}
		if !waitForTick() {
			return nil
		}
	}
}
