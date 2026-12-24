package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type purchasingExpiryStub struct {
	calls atomic.Int32
	err   error
	onRun func()
}

func (stub *purchasingExpiryStub) Run(context.Context) (int, error) {
	stub.calls.Add(1)
	if stub.onRun != nil {
		stub.onRun()
	}
	return 0, stub.err
}

func TestPeriodicPurchasingExpiryRunnerRunsAndStopsOnCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stub := &purchasingExpiryStub{
		err: errors.New("transient"),
		onRun: func() {
			cancel()
		},
	}
	runner := periodicPurchasingExpiryRunner{sweeper: stub, cadence: time.Millisecond}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if stub.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", stub.calls.Load())
	}
}

func TestPeriodicPurchasingExpiryRunnerRejectsMissingDependencies(t *testing.T) {
	t.Parallel()
	runner := periodicPurchasingExpiryRunner{}
	if err := runner.Run(context.Background()); err == nil {
		t.Fatal("expected error for missing dependencies")
	}
}
