package main

import (
	"context"
	"errors"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// mdmEnrolmentLockCadence paces the search for devices waiting in Setup
// Assistant. Every pass is one settings read while the setting is off.
const mdmEnrolmentLockCadence = 5 * time.Second

// mdmEnrolmentLockMaxBackoffTicks bounds the wait after repeated failed passes
// to one minute, well inside the shortest useful hold.
const mdmEnrolmentLockMaxBackoffTicks = 12

// newMDMEnrolmentLockRuntime requests Activation Lock for the iPhones and iPads
// waiting in Setup Assistant while the mdm.ade.activationLock setting is on
// (#4378). It has a runner of its own because a pass lasts as long as its
// slowest Apple request, over a minute, and the held-release sweep shares a one-second loop with profile
// delivery. The release reads the outcome from the database.
func newMDMEnrolmentLockRuntime(routes *httpapi.MDMActivationLockRoutesConfig) serviceRunner {
	if routes == nil {
		return idleServiceRunner{}
	}
	return periodicMDMEnrolmentLockRunner{lock: routes.Service.LockWaitingEnrolments, cadence: mdmEnrolmentLockCadence}
}

type periodicMDMEnrolmentLockRunner struct {
	lock    func(context.Context) error
	cadence time.Duration
}

func (runner periodicMDMEnrolmentLockRunner) Run(ctx context.Context) error {
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	backoff := obs.NewWorkerBackoff(mdmEnrolmentLockMaxBackoffTicks)
	for {
		tick := obs.StartWorkerTick(ctx, obs.WorkerMDMEnrolmentLock)
		err := runner.lock(ctx)
		if ctx.Err() != nil {
			return nil
		}
		switch {
		case err == nil:
			backoff.Succeeded()
		case errors.Is(err, activationlock.ErrEnrolmentLockDevice):
			// The failed device already waits for its own next try. Backing off
			// here would keep the others from their request until the hold limit
			// releases them unlocked.
			tick.Failed(obs.WorkerCauseTaskFailed)
			obs.Logger(ctx).WarnContext(ctx, "MDM enrolment lock failed for a device; retrying")
			backoff.Succeeded()
		default:
			// A fixed message: driver errors can carry row values.
			tick.Failed(obs.WorkerCauseUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "MDM enrolment lock pass failed; retrying")
			backoff.Failed()
		}
		if !backoff.Wait(ctx, ticker.C) {
			return nil
		}
	}
}
