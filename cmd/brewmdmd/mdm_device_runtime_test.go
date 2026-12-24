package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

type mdmDeviceReconcilerFunc func(context.Context) error

func (reconcile mdmDeviceReconcilerFunc) Reconcile(ctx context.Context) error { return reconcile(ctx) }

func TestMDMDeviceReconciliationStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	runner := periodicMDMDeviceRunner{cadence: time.Hour, service: mdmDeviceReconcilerFunc(func(context.Context) error {
		calls++
		cancel()
		return context.Canceled
	})}
	if err := runner.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("reconciliation calls = %d, want one", calls)
	}
}

func TestMDMDeviceReconciliationSurvivesFailure(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	calls := 0
	runner := periodicMDMDeviceRunner{cadence: time.Millisecond, service: mdmDeviceReconcilerFunc(func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New(workerTickSeed)
		}
		cancel()
		return nil
	})}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("reconcile failure reached the supervisor: %v", err)
	}
	if calls != 2 {
		t.Fatalf("reconcile calls = %d, want the failed one and a retry", calls)
	}
	requireFixedWarning(t, capture, "MDM reconciliation failed; retrying next interval")
}
