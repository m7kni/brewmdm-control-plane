package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/remediation"
)

// workerTickSeed stands in for the driver, provider and row detail a worker
// error can carry. None of it may reach a signal.
const workerTickSeed = "SERIAL-C02WORKERSEED 7f3c1a2e-0b5d-4c6e-9f80-1a2b3c4d5e6f SELECT * FROM mdm_enrolments"

func workerTickObservation(t *testing.T) (context.Context, *obstest.Capture) {
	t.Helper()
	capture := obstest.NewCapture(t)
	return obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo)), capture
}

func requireFailedWorkerTick(t *testing.T, capture *obstest.Capture, domain string) {
	t.Helper()
	if n := obstest.RequireWorkerTick(t, capture, domain, "failed", "unavailable", ""); n != 1 {
		t.Fatalf("%s failed ticks = %d, want 1", domain, n)
	}
	obstest.AssertNoLeaks(t, capture.ExportedFields(t), []byte(workerTickSeed), []byte("SERIAL-C02WORKERSEED"), []byte("7f3c1a2e-0b5d-4c6e-9f80-1a2b3c4d5e6f"))
}

// scriptedLayerComposer fails its first tick and ends the run on its second.
type scriptedLayerComposer struct {
	calls  int
	cancel context.CancelFunc
}

func (worker *scriptedLayerComposer) TickEvaluations(context.Context) (int, error) {
	worker.calls++
	if worker.calls == 1 {
		return 0, errors.New(workerTickSeed)
	}
	worker.cancel()
	return 0, nil
}

func (worker *scriptedLayerComposer) Tick(ctx context.Context) error {
	_, err := worker.TickEvaluations(ctx)
	return err
}

func TestLayerComposerFailedTickIsVisibleAtInfo(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	worker := &scriptedLayerComposer{cancel: cancel}
	if err := (periodicMDMLayerComposerRunner{worker: worker, cadence: time.Millisecond}).Run(ctx); err != nil {
		t.Fatalf("composer runner error = %v", err)
	}
	requireFailedWorkerTick(t, capture, "mdm-layer-composer")
}

// countingLayerComposer reports a scripted number of evaluations per tick and
// ends the run after the last one.
type countingLayerComposer struct {
	evaluations []int
	calls       int
	cancel      context.CancelFunc
}

func (worker *countingLayerComposer) TickEvaluations(context.Context) (int, error) {
	n := worker.evaluations[worker.calls]
	worker.calls++
	if worker.calls == len(worker.evaluations) {
		worker.cancel()
	}
	return n, nil
}

func (worker *countingLayerComposer) Tick(ctx context.Context) error {
	_, err := worker.TickEvaluations(ctx)
	return err
}

func TestLayerComposerSpansOnlyTicksThatEvaluated(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	worker := &countingLayerComposer{evaluations: []int{0, 3, 0}, cancel: cancel}
	if err := (periodicMDMLayerComposerRunner{worker: worker, cadence: time.Millisecond}).Run(ctx); err != nil {
		t.Fatalf("composer runner error = %v", err)
	}
	if worker.calls != 3 {
		t.Fatalf("composer ticks = %d, want 3", worker.calls)
	}
	spans := capture.Traces.GetSpans()
	if len(spans) != 1 || spans[0].Name != "brewmdm.worker.mdm-layer-composer" {
		t.Fatalf("composer spans = %d, want one for the tick that evaluated", len(spans))
	}
	if len(capture.Logs) != 0 {
		t.Fatal("idle and completed composer ticks must stay at debug")
	}
}

func TestLayerComposerDoesNotEvaluateReadyTickAfterCancellation(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	worker := &countingLayerComposer{evaluations: []int{1, 1}, cancel: cancel}
	runner := periodicMDMLayerComposerRunner{worker: worker}
	ready := make(chan struct{}, 1)
	ready <- struct{}{}

	err := runner.runTicks(ctx, func() bool {
		cancel()
		// Force the ticker arm to win when both the tick and cancellation are ready.
		select {
		case <-ready:
			return true
		default:
			return false
		}
	})
	if err != nil {
		t.Fatalf("composer runner error = %v, want nil on cancellation", err)
	}
	if worker.calls != 1 {
		t.Fatalf("composer evaluations = %d, want only the tick before cancellation", worker.calls)
	}
	if spans := capture.Traces.GetSpans(); len(spans) != 1 || spans[0].Name != "brewmdm.worker.mdm-layer-composer" {
		t.Fatalf("composer spans = %d, want one for the tick before cancellation", len(spans))
	}
}

// scriptedVettedCommandSweeper fails its first sweep and ends the run on its second.
type scriptedVettedCommandSweeper struct {
	calls  int
	cancel context.CancelFunc
}

func (sweeper *scriptedVettedCommandSweeper) SweepResults(context.Context, uint64) (uint64, error) {
	sweeper.calls++
	if sweeper.calls == 1 {
		return 0, errors.New(workerTickSeed)
	}
	sweeper.cancel()
	return 0, nil
}

func TestVettedCommandRetentionFailedTickIsVisibleAndNotFatal(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sweeper := &scriptedVettedCommandSweeper{cancel: cancel}
	if err := (periodicVettedCommandRetentionRunner{service: sweeper, cadence: time.Millisecond, batchSize: 1}).Run(ctx); err != nil {
		t.Fatalf("vetted command retention runner error = %v, want nil", err)
	}
	if sweeper.calls != 2 {
		t.Fatalf("sweeps = %d, want the failed one and a retry", sweeper.calls)
	}
	requireFailedWorkerTick(t, capture, "maintenance")
	requireFixedWarning(t, capture, "vetted command retention sweep failed; retrying next interval")
}

// scriptedRemediationScheduler fails its first run and ends the run on its second.
type scriptedRemediationScheduler struct {
	calls  int
	cancel context.CancelFunc
}

func (scheduler *scriptedRemediationScheduler) Run(context.Context) (remediation.Result, error) {
	scheduler.calls++
	if scheduler.calls == 1 {
		return remediation.Result{}, errors.New(workerTickSeed)
	}
	scheduler.cancel()
	return remediation.Result{}, nil
}

func TestRemediationFailedTickIsVisibleAndNotFatal(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	scheduler := &scriptedRemediationScheduler{cancel: cancel}
	if err := (periodicRemediationRunner{scheduler: scheduler, cadence: time.Millisecond}).Run(ctx); err != nil {
		t.Fatalf("remediation runner error = %v, want nil", err)
	}
	if scheduler.calls != 2 {
		t.Fatalf("runs = %d, want the failed one and a retry", scheduler.calls)
	}
	requireFailedWorkerTick(t, capture, "maintenance")
	requireFixedWarning(t, capture, "automatic remediation tick failed; retrying next interval")
}

// requireFixedWarning asserts exactly one exported warning with this fixed
// message and no attributes, so no error text can ride on it.
func requireFixedWarning(t *testing.T, capture *obstest.Capture, message string) {
	t.Helper()
	count := 0
	for _, record := range capture.Logs {
		if record.Body().AsString() != message {
			continue
		}
		if record.SeverityText() != "WARN" || record.AttributesLen() != 0 {
			t.Fatalf("warning %q severity %s with %d attributes, want WARN with none", message, record.SeverityText(), record.AttributesLen())
		}
		count++
	}
	if count != 1 {
		t.Fatalf("warning %q count = %d, want 1", message, count)
	}
}
