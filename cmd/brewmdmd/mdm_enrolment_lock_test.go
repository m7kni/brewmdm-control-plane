package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

func TestMDMEnrolmentLockSurvivesAFailedPass(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	calls := 0
	runner := periodicMDMEnrolmentLockRunner{cadence: time.Millisecond, lock: func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New(workerTickSeed)
		}
		cancel()
		return nil
	}}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("a failed pass reached the supervisor: %v", err)
	}
	if calls != 2 {
		t.Fatalf("passes = %d, want the failed one and a retry", calls)
	}
	requireFailedWorkerTick(t, capture, "mdm-enrolment-lock")
	requireFixedWarning(t, capture, "MDM enrolment lock pass failed; retrying")
}

// One failing device must not slow the passes that the other waiting devices
// depend on. With the failure backoff these passes would need many more ticks.
func TestMDMEnrolmentLockDoesNotBackOffForOneDevice(t *testing.T) {
	const cadence, passes = 5 * time.Millisecond, 20
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithTimeout(ctx, 100*cadence)
	defer cancel()
	calls := 0
	runner := periodicMDMEnrolmentLockRunner{cadence: cadence, lock: func(context.Context) error {
		calls++
		if calls > passes {
			cancel()
			return nil
		}
		return errors.Join(activationlock.ErrEnrolmentLockDevice, errors.New(workerTickSeed))
	}}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("a failing device reached the supervisor: %v", err)
	}
	if calls != passes+1 {
		t.Fatalf("passes = %d, want %d at the ordinary cadence", calls, passes+1)
	}
	if got := obstest.RequireWorkerTick(t, capture, string(obs.WorkerMDMEnrolmentLock), "failed", string(obs.WorkerCauseTaskFailed), ""); got != passes {
		t.Fatalf("failed ticks = %d, want %d", got, passes)
	}
	obstest.AssertNoLeaks(t, capture.ExportedFields(t), []byte(workerTickSeed))
}

func TestMDMEnrolmentLockRunsWithTheActivationLockService(t *testing.T) {
	if _, idle := newMDMEnrolmentLockRuntime(nil).(idleServiceRunner); !idle {
		t.Error("without MDM the runner must idle")
	}
	routes := &httpapi.MDMActivationLockRoutesConfig{Service: &activationlock.Service{}}
	if runner, ok := newMDMEnrolmentLockRuntime(routes).(periodicMDMEnrolmentLockRunner); !ok || runner.lock == nil || runner.cadence != mdmEnrolmentLockCadence {
		t.Error("with MDM the runner must lock waiting enrolments")
	}
}
