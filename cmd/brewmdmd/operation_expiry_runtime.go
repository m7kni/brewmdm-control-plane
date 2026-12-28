package main

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

type operationExpirer interface {
	ExpireDueTargets(context.Context) (int64, error)
}

type ubuntuUpdateExpirer interface {
	ExpireDueRequests(context.Context) (int64, error)
}

// operationExpiryRunner closes operation targets and Ubuntu security update
// requests whose deadline has passed. It is the only fleet-wide expiry sweep:
// the agent poll path never runs one, and a polling device still expires its
// own due work inside its poll path. Each cycle drains the backlog (each store
// closes a bounded batch per call) and then waits for the next tick. A failed
// sweep is never fatal: it logs one fixed message with no error text (driver
// errors can carry row values) and the next tick retries.
type operationExpiryRunner struct {
	service       operationExpirer
	ubuntuUpdates ubuntuUpdateExpirer
	cadence       time.Duration
	logger        *slog.Logger
	// ticks replaces the cadence ticker in tests.
	ticks <-chan time.Time
}

func (runner operationExpiryRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.service == nil || runner.cadence <= 0 || runner.logger == nil {
		return errors.New("operation expiry dependencies are unavailable")
	}
	ticks := runner.ticks
	if ticks == nil {
		ticker := time.NewTicker(runner.cadence)
		defer ticker.Stop()
		ticks = ticker.C
	}
	for {
		runner.drain(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-ticks:
		}
	}
}

func (runner operationExpiryRunner) drain(ctx context.Context) {
	for ctx.Err() == nil {
		count, err := runner.service.ExpireDueTargets(ctx)
		if err != nil {
			if ctx.Err() == nil {
				runner.logger.WarnContext(ctx, "operation expiry sweep failed; retrying next interval")
			}
			break
		}
		if count <= 0 {
			break
		}
	}
	if runner.ubuntuUpdates == nil {
		return
	}
	for ctx.Err() == nil {
		count, err := runner.ubuntuUpdates.ExpireDueRequests(ctx)
		if err != nil {
			if ctx.Err() == nil {
				runner.logger.WarnContext(ctx, "ubuntu security update expiry sweep failed; retrying next interval")
			}
			return
		}
		if count <= 0 {
			return
		}
	}
}
