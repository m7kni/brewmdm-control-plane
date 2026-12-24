package advisory

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

type failedSchedulerRefresher struct{ err error }

func (stub failedSchedulerRefresher) Refresh(context.Context) (RefreshReceipt, error) {
	return RefreshReceipt{}, stub.err
}

func TestRefreshSchedulerReportsRefreshFailure(t *testing.T) {
	capture := obstest.NewCapture(t)
	ctx := obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo))
	scheduler := NewRefreshScheduler(ctx, failedSchedulerRefresher{err: errors.New("sensitive driver detail")})
	scheduler.Schedule()
	deadline := time.Now().Add(time.Second)
	for scheduler.Running() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if scheduler.Running() {
		t.Fatal("scheduler did not finish")
	}
	if n := obstest.RequireWorkerTick(t, capture, "maintenance", "failed", "unavailable", ""); n != 1 {
		t.Fatalf("failed ticks = %d, want 1", n)
	}
	if got := string(capture.ExportedFields(t)); !strings.Contains(got, "advisory refresh failed") || !strings.Contains(got, "error.cause=refresh") || strings.Contains(got, "sensitive driver detail") {
		t.Fatalf("unsafe or missing log: %s", got)
	}
}

func TestRefreshSchedulerReportsClosedStageAndSuppressesShutdown(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "stage", true: "shutdown"}[shutdown], func(t *testing.T) {
			capture := obstest.NewCapture(t)
			base, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx := obs.WithLogger(base, obs.NewLogger(slog.LevelInfo))
			err := unavailableAt("begin_transaction", errors.New("private driver detail"))
			if !errors.Is(err, ErrUnavailable) {
				t.Fatal("sentinel lost")
			}
			refresher := schedulerFailureFunc(func(context.Context) (RefreshReceipt, error) {
				if shutdown {
					cancel()
				}
				return RefreshReceipt{}, err
			})
			scheduler := NewRefreshScheduler(ctx, refresher)
			scheduler.Schedule()
			deadline := time.Now().Add(time.Second)
			for scheduler.Running() && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if scheduler.Running() {
				t.Fatal("scheduler did not finish")
			}
			got := string(capture.ExportedFields(t))
			if shutdown {
				if strings.Contains(got, "advisory refresh failed") {
					t.Fatalf("shutdown logged: %s", got)
				}
				if len(capture.Traces.GetSpans()) != 0 {
					t.Fatal("shutdown recorded a tick")
				}
				obstest.AssertNoLeaks(t, capture.ExportedFields(t), []byte("private driver detail"))
			} else {
				if n := obstest.RequireWorkerTick(t, capture, "maintenance", "failed", "unavailable", ""); n != 1 {
					t.Fatalf("failed ticks = %d", n)
				}
				if !strings.Contains(got, "error.cause=begin_transaction") || strings.Contains(got, "private driver detail") {
					t.Fatalf("unsafe log: %s", got)
				}
			}
		})
	}
}

type schedulerFailureFunc func(context.Context) (RefreshReceipt, error)

func (fn schedulerFailureFunc) Refresh(ctx context.Context) (RefreshReceipt, error) { return fn(ctx) }

type schedulerRefresherStub struct {
	mu      sync.Mutex
	calls   int
	started chan struct{}
	release chan struct{}
}

func (stub *schedulerRefresherStub) Refresh(context.Context) (RefreshReceipt, error) {
	stub.mu.Lock()
	stub.calls++
	stub.mu.Unlock()
	stub.started <- struct{}{}
	<-stub.release
	return RefreshReceipt{}, nil
}

func (stub *schedulerRefresherStub) Calls() int {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return stub.calls
}

func TestRefreshSchedulerCoalescesHeadAdvancesWithoutBlockingAcknowledgement(t *testing.T) {
	t.Parallel()
	stub := &schedulerRefresherStub{started: make(chan struct{}, 2), release: make(chan struct{}, 2)}
	scheduler := NewRefreshScheduler(context.Background(), stub)
	scheduler.Schedule()
	select {
	case <-stub.started:
	case <-time.After(time.Second):
		t.Fatal("first refresh did not start")
	}

	scheduler.Schedule()
	scheduler.Schedule()
	stub.release <- struct{}{}
	select {
	case <-stub.started:
	case <-time.After(time.Second):
		t.Fatal("coalesced refresh did not start")
	}
	stub.release <- struct{}{}

	deadline := time.After(time.Second)
	for scheduler.Running() {
		select {
		case <-deadline:
			t.Fatalf("scheduler remained running after %d calls", stub.Calls())
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if got := stub.Calls(); got != 2 {
		t.Fatalf("refresh calls = %d, want 2", got)
	}
}

type timingRefresher struct{ starts chan time.Time }

func (stub *timingRefresher) Refresh(context.Context) (RefreshReceipt, error) {
	stub.starts <- time.Now()
	return RefreshReceipt{}, nil
}

// The clock is the test's own: on a busy machine the fifty calls outlast the spacing.
func TestRefreshSchedulerSpacesConsecutiveRefreshes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stub := &timingRefresher{starts: make(chan time.Time, 100)}
		scheduler := NewRefreshScheduler(ctx, stub)
		scheduler.WithMinimumSpacing(200 * time.Millisecond)
		scheduler.Schedule()
		first := <-stub.starts
		for i := 0; i < 50; i++ {
			scheduler.Schedule()
			time.Sleep(2 * time.Millisecond)
		}
		select {
		case second := <-stub.starts:
			t.Fatalf("second refresh started early after %v", second.Sub(first))
		case <-time.After(time.Until(first.Add(150 * time.Millisecond))):
		}
		select {
		case second := <-stub.starts:
			if second.Sub(first) < 200*time.Millisecond {
				t.Fatalf("spacing = %v, want at least 200ms", second.Sub(first))
			}
		case <-time.After(time.Second):
			t.Fatal("trailing refresh did not start")
		}
		select {
		case <-stub.starts:
			t.Fatal("more than one trailing refresh")
		case <-time.After(250 * time.Millisecond):
		}
	})
}

func TestRefreshSchedulerSpacesAfterBecomingIdle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stub := &timingRefresher{starts: make(chan time.Time, 2)}
	scheduler := NewRefreshScheduler(ctx, stub).WithMinimumSpacing(200 * time.Millisecond)
	scheduler.Schedule()
	first := <-stub.starts
	deadline := time.After(time.Second)
	for scheduler.Running() {
		select {
		case <-deadline:
			t.Fatal("first refresh did not finish")
		case <-time.After(time.Millisecond):
		}
	}
	scheduler.Schedule()
	select {
	case second := <-stub.starts:
		if second.Sub(first) < 200*time.Millisecond {
			t.Fatalf("idle spacing = %v, want at least 200ms", second.Sub(first))
		}
	case <-time.After(time.Second):
		t.Fatal("refresh after idle did not start")
	}
}

func TestRefreshSchedulerCancellationSuppressesTrailingRefresh(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stub := &timingRefresher{starts: make(chan time.Time, 2)}
	scheduler := NewRefreshScheduler(ctx, stub).WithMinimumSpacing(2 * time.Second)
	scheduler.Schedule()
	<-stub.starts
	// The first refresh can have completed before this notification arrives.
	scheduler.Schedule()
	time.Sleep(30 * time.Millisecond)
	cancel()
	deadline := time.NewTimer(300 * time.Millisecond)
	defer deadline.Stop()
	for scheduler.Running() {
		select {
		case <-deadline.C:
			t.Fatal("scheduler did not stop after cancellation")
		case <-time.After(time.Millisecond):
		}
	}
	select {
	case <-stub.starts:
		t.Fatal("trailing refresh started after cancellation")
	default:
	}
}

func TestRefreshSchedulerRunsWithoutInventoryChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stub := &schedulerRefresherStub{started: make(chan struct{}, 1), release: make(chan struct{}, 1)}
	scheduler := NewRefreshScheduler(ctx, stub)
	reads := 0
	// The first read fails: the trigger must try again, not end.
	due := func(context.Context) (time.Duration, error) {
		if reads++; reads == 1 {
			return 0, ErrUnavailable
		}
		return 0, nil
	}
	finished := make(chan error, 1)
	go func() { finished <- scheduler.RunPeriodic(ctx, time.Millisecond, due) }()
	select {
	case <-stub.started:
	case <-time.After(time.Second):
		t.Fatal("periodic refresh did not start")
	}
	stub.release <- struct{}{}
	// The trigger belongs to whoever runs it: it ends with that context.
	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("RunPeriodic() = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("periodic trigger did not end with its context")
	}
	if err := scheduler.RunPeriodic(context.Background(), 0, due); err == nil {
		t.Fatal("RunPeriodic() accepted a zero retry")
	}
}

func TestRefreshSchedulerNoticesThatARefreshCameForward(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stub := &schedulerRefresherStub{started: make(chan struct{}, 1), release: make(chan struct{}, 1)}
	scheduler := NewRefreshScheduler(ctx, stub)
	reads := 0
	// A refresh that an inventory upload asked for left versions without an answer
	// after the first read, so the next one is due long before a day has passed.
	due := func(context.Context) (time.Duration, error) {
		if reads++; reads == 1 {
			return 24 * time.Hour, nil
		}
		return 0, nil
	}
	finished := make(chan error, 1)
	go func() { finished <- scheduler.RunPeriodic(ctx, time.Millisecond, due) }()
	select {
	case <-stub.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the trigger slept through a refresh that came forward")
	}
	stub.release <- struct{}{}
	cancel()
	if err := <-finished; err != nil {
		t.Fatalf("RunPeriodic() = %v", err)
	}
}
