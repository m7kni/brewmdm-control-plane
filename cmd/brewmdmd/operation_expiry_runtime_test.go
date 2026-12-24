package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type scriptedOperationExpirer struct {
	results []int64
	errs    []error
	calls   atomic.Int32
	called  chan int32
}

func (service *scriptedOperationExpirer) ExpireDueTargets(context.Context) (int64, error) {
	index := service.calls.Add(1) - 1
	defer func() { service.called <- index + 1 }()
	return service.results[index], service.errs[index]
}

func awaitExpiryCall(t *testing.T, called <-chan int32, want int32) {
	t.Helper()
	select {
	case got := <-called:
		if got != want {
			t.Fatalf("call number = %d, want %d", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("call %d never happened", want)
	}
}

func assertNoExpiryCall(t *testing.T, called <-chan int32) {
	t.Helper()
	select {
	case got := <-called:
		t.Fatalf("unexpected call %d before the next tick", got)
	case <-time.After(100 * time.Millisecond):
	}
}

// The runner repeats the sweep straight away while it reports work, waits for
// the tick once it reports none, survives a failed sweep without logging its
// text, and stops cleanly on cancellation.
func TestOperationExpiryRunnerDrainsAndSurvivesFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	service := &scriptedOperationExpirer{
		results: []int64{256, 3, 0, 0, 0},
		errs:    []error{nil, nil, nil, errors.New("row value 11111111-1111-4111-8111-111111111111"), nil},
		called:  make(chan int32, 8),
	}
	ticks := make(chan time.Time)
	var logs bytes.Buffer
	runner := operationExpiryRunner{service: service, cadence: time.Hour, logger: slog.New(slog.NewTextHandler(&logs, nil)), ticks: ticks}
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	for call := int32(1); call <= 3; call++ {
		awaitExpiryCall(t, service.called, call)
	}
	assertNoExpiryCall(t, service.called)

	ticks <- time.Now()
	awaitExpiryCall(t, service.called, 4)
	assertNoExpiryCall(t, service.called)
	ticks <- time.Now()
	awaitExpiryCall(t, service.called, 5)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop on cancellation")
	}
	if strings.Contains(logs.String(), "11111111") || strings.Count(logs.String(), "operation expiry sweep failed") != 1 {
		t.Fatalf("logs = %s", logs.String())
	}
	if err := (operationExpiryRunner{}).Run(context.Background()); err == nil {
		t.Fatal("a runner without a service ran")
	}
}
