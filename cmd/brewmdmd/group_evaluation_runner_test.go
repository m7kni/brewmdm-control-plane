package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

type cancelScheduledEvaluation struct{}

func (cancelScheduledEvaluation) EvaluateScheduled(ctx context.Context) ([]groups.ScheduledEvaluation, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

type scheduledEvaluationFixture struct {
	calls chan int
	count int
}

func (f *scheduledEvaluationFixture) EvaluateScheduled(context.Context) ([]groups.ScheduledEvaluation, error) {
	f.count++
	f.calls <- f.count
	if f.count == 1 {
		return nil, errors.New("sensitive failure identifier")
	}
	return nil, nil
}

func TestPeriodicGroupEvaluationContinuesAfterFailure(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}))
	fixture := &scheduledEvaluationFixture{calls: make(chan int, 3)}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- (periodicGroupEvaluationRunner{service: fixture, cadence: time.Millisecond, logger: logger}).Run(ctx)
	}()
	for want := 1; want <= 3; want++ {
		select {
		case got := <-fixture.calls:
			if got != want {
				t.Fatalf("call = %d, want %d", got, want)
			}
		case err := <-done:
			t.Fatalf("runner stopped before later tick: %v", err)
		case <-ctx.Done():
			t.Fatal("timed out waiting for later tick")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop")
	}
	if got := strings.TrimSpace(logs.String()); got != "level=WARN msg=\"scheduled group evaluation failed\"" {
		t.Fatalf("warning = %q", got)
	}
}

// A request makes the runner evaluate before its next tick, and only once the
// rest after the previous pass is over. A request made before a pass began is
// answered by that pass.
func TestPeriodicGroupEvaluationRunsEarlyWhenPrompted(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	fixture := &scheduledEvaluationFixture{calls: make(chan int, 4), count: 1}
	prompt := newGroupEvaluationPrompt()
	prompt.Request()
	prompt.Request()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- (periodicGroupEvaluationRunner{service: fixture, cadence: time.Hour, logger: logger, prompt: prompt, promptRest: 20 * time.Millisecond}).Run(ctx)
	}()
	next := func(want int) {
		t.Helper()
		select {
		case got := <-fixture.calls:
			if got != want {
				t.Fatalf("pass = %d, want %d", got, want)
			}
		case err := <-done:
			t.Fatalf("runner stopped early: %v", err)
		case <-ctx.Done():
			t.Fatalf("no pass %d", want)
		}
	}
	next(2)
	// The request made before the first pass does not buy a second one.
	select {
	case got := <-fixture.calls:
		t.Fatalf("pass %d ran with no request since the last one", got)
	case <-time.After(200 * time.Millisecond):
	}
	asked := time.Now()
	prompt.Request()
	next(3)
	if waited := time.Since(asked); waited > 2*time.Second {
		t.Fatalf("a prompted pass took %s", waited)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop")
	}
}

func TestPeriodicGroupEvaluationDependenciesAndCancellation(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	valid := periodicGroupEvaluationRunner{service: cancelScheduledEvaluation{}, cadence: time.Millisecond, logger: logger}
	cases := []struct {
		name   string
		ctx    context.Context
		runner periodicGroupEvaluationRunner
	}{
		{"nil context", nil, valid},
		{"nil service", context.Background(), periodicGroupEvaluationRunner{cadence: time.Millisecond, logger: logger}},
		{"zero cadence", context.Background(), periodicGroupEvaluationRunner{service: cancelScheduledEvaluation{}, logger: logger}},
		{"negative cadence", context.Background(), periodicGroupEvaluationRunner{service: cancelScheduledEvaluation{}, cadence: -time.Second, logger: logger}},
		{"nil logger", context.Background(), periodicGroupEvaluationRunner{service: cancelScheduledEvaluation{}, cadence: time.Millisecond}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.runner.Run(tc.ctx); err == nil {
				t.Fatal("missing dependency accepted")
			}
		})
	}
	var logs bytes.Buffer
	valid.logger = slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := valid.Run(ctx); err != nil {
		t.Fatalf("canceled evaluation: %v", err)
	}
	if logs.Len() != 0 {
		t.Fatalf("cancellation logged: %q", logs.String())
	}
}
