package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type recordingReplaySweeper struct {
	mu      sync.Mutex
	results []uint64
	errs    []error
	calls   int
	done    chan struct{}
}

func (sweeper *recordingReplaySweeper) SweepExpiredTerminalReplay(_ context.Context, batch uint64) (uint64, error) {
	sweeper.mu.Lock()
	defer sweeper.mu.Unlock()
	index := sweeper.calls
	sweeper.calls++
	if index == len(sweeper.results)-1 && sweeper.done != nil {
		close(sweeper.done)
	}
	if index >= len(sweeper.results) {
		return 0, nil
	}
	if index < len(sweeper.errs) && sweeper.errs[index] != nil {
		return 0, sweeper.errs[index]
	}
	if sweeper.results[index] > batch {
		return batch, nil
	}
	return sweeper.results[index], nil
}

func TestUpgradeSafetyReplaySweepDrainsFullBatchesThenStops(t *testing.T) {
	sweeper := &recordingReplaySweeper{results: []uint64{2, 2, 1}}
	runner := periodicUpgradeSafetyReplaySweepRunner{service: sweeper, cadence: time.Hour, batchSize: 2}
	if err := runner.drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sweeper.calls != 3 {
		t.Fatalf("drain made %d sweeps, want 3 (two full batches, then a short one)", sweeper.calls)
	}
}

func TestUpgradeSafetyReplaySweepRetriesAfterAFailureAndStopsOnCancel(t *testing.T) {
	done := make(chan struct{})
	sweeper := &recordingReplaySweeper{results: []uint64{0, 0}, errs: []error{errors.New("database unavailable")}, done: done}
	runner := periodicUpgradeSafetyReplaySweepRunner{service: sweeper, cadence: time.Millisecond, batchSize: 10}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- runner.Run(ctx) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the sweep did not run again after a failed interval")
	}
	cancel()
	if err := <-result; err != nil {
		t.Fatalf("Run after cancellation = %v, want nil", err)
	}
}

func TestUpgradeSafetyReplaySweepRefusesMissingDependencies(t *testing.T) {
	if err := (periodicUpgradeSafetyReplaySweepRunner{cadence: time.Hour, batchSize: 1}).Run(context.Background()); err == nil {
		t.Fatal("Run without a sweeper succeeded")
	}
}
