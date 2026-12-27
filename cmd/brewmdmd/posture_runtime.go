package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// Posture reads, check policies and the posture sweep (which also handles
// agent-only check-policy grace and approved remediation scripts) serve
// deployments with or without MDM. Benchmark authoring still requires MDM.
func newPostureRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, limits adminapi.Limits, logger *slog.Logger) (*httpapi.PostureRoutesConfig, serviceRunner, error) {
	if pool == nil || sessions == nil {
		return nil, nil, errors.New("device posture storage unavailable")
	}
	if logger == nil {
		logger = obs.Logger(context.Background())
	}
	postureLimits, err := adminapi.PostureLimitsV1()
	if err != nil {
		return nil, nil, err
	}
	service, err := posture.NewService(pool, postureLimits)
	if err != nil {
		return nil, nil, err
	}
	routes := &httpapi.PostureRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin, Limits: postureLimits, ResponseBytes: limits.ResponseBytes}
	runner := postureSweepRunner{sweeper: service, cadence: service.SweepInterval(), logger: logger}
	if process.MDM == nil {
		return routes, runner, nil
	}
	benchmarkLimits, err := adminapi.BenchmarkSourceLimitsV1()
	if err != nil {
		return nil, nil, err
	}
	// A shipped release that no longer imports is not offered and the catalogue
	// says so. It never stops the server, posture or the imported revisions.
	releases, refused := benchmark.Published()
	benchmarks, err := benchmark.NewService(pool, service, releases, refused, benchmarkLimits, postureLimits.OperationTimeout)
	if err != nil {
		return nil, nil, err
	}
	for _, release := range benchmarks.Refused() {
		logger.Warn("shipped security benchmark refused; it is not offered", "release", release.Name, "code", release.Code)
	}
	routes.Benchmarks = benchmarks
	return routes, runner, nil
}

type postureSweeper interface {
	Sweep(context.Context) (int, error)
}

// postureSweepRunner runs the posture sweep on its cadence. A failed sweep is
// never fatal: it logs one fixed message with no error text (driver errors can
// carry row values) and the next tick retries, so a posture fault cannot stop
// the other maintenance work.
type postureSweepRunner struct {
	sweeper postureSweeper
	cadence time.Duration
	logger  *slog.Logger
}

func (runner postureSweepRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.sweeper == nil || runner.cadence <= 0 || runner.logger == nil {
		return errors.New("posture sweep dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return nil
		}
		if _, err := runner.sweeper.Sweep(ctx); err != nil && ctx.Err() == nil {
			runner.logger.WarnContext(ctx, "posture sweep failed; retrying next interval")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
