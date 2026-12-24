package main

import (
	"context"
	"errors"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// The terminal replay sweep runs often enough that expired material outlives
// the protocol's terminalReplayRetentionSeconds by at most one interval. A
// replay is refused from the bound itself, whether or not the sweep has run.
const (
	upgradeSafetyReplaySweepCadence = 10 * time.Minute
	upgradeSafetyReplaySweepBatch   = 1_000
	// upgradeSafetyReplaySweepPasses caps one interval's drain so a backlog is
	// worked off over several intervals instead of holding the runner.
	upgradeSafetyReplaySweepPasses = 50
)

type upgradeSafetyReplaySweeper interface {
	SweepExpiredTerminalReplay(context.Context, uint64) (uint64, error)
}

// periodicUpgradeSafetyReplaySweepRunner removes terminal upgrade-safety replay
// material once its retention expires, on server time alone: an endpoint that
// never reports again still loses its replay entries.
type periodicUpgradeSafetyReplaySweepRunner struct {
	service   upgradeSafetyReplaySweeper
	cadence   time.Duration
	batchSize uint64
}

func (runner periodicUpgradeSafetyReplaySweepRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.service == nil || runner.cadence <= 0 || runner.batchSize == 0 {
		return errors.New("upgrade-safety replay sweep dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	for {
		if err := runner.drain(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			obs.StartWorkerTick(ctx, obs.WorkerMaintenance).Failed(obs.WorkerCauseUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "upgrade-safety terminal replay sweep failed; retrying next interval")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (runner periodicUpgradeSafetyReplaySweepRunner) drain(ctx context.Context) error {
	for pass := 0; pass < upgradeSafetyReplaySweepPasses; pass++ {
		removed, err := runner.service.SweepExpiredTerminalReplay(ctx, runner.batchSize)
		if err != nil {
			return err
		}
		if removed < runner.batchSize {
			return nil
		}
	}
	return nil
}
