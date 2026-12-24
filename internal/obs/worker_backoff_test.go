package obs

import (
	"context"
	"testing"
	"time"
)

func TestWorkerBackoffDoublesToItsBoundAndResets(t *testing.T) {
	backoff := NewWorkerBackoff(5)
	consumed := func() int {
		t.Helper()
		ticks := make(chan time.Time, 64)
		for range cap(ticks) {
			ticks <- time.Time{}
		}
		if !backoff.Wait(context.Background(), ticks) {
			t.Fatal("wait ended without cancellation")
		}
		return cap(ticks) - len(ticks)
	}
	if got := consumed(); got != 1 {
		t.Fatalf("healthy wait = %d ticks, want 1", got)
	}
	for i, want := range []int{1, 2, 4, 5, 5, 5} {
		backoff.Failed()
		if got := consumed(); got != want {
			t.Fatalf("failure %d waited %d ticks, want %d", i+1, got, want)
		}
	}
	backoff.Succeeded()
	if got := consumed(); got != 1 {
		t.Fatalf("wait after success = %d ticks, want 1", got)
	}
}

func TestWorkerBackoffStaysBoundedOverALongFailureRun(t *testing.T) {
	backoff := NewWorkerBackoff(30)
	for range 10_000 {
		backoff.Failed()
	}
	if got := backoff.ticks(); got != 30 {
		t.Fatalf("ticks after a long failure run = %d, want the bound 30", got)
	}
}

func TestWorkerBackoffWaitStopsOnCancellation(t *testing.T) {
	backoff := NewWorkerBackoff(8)
	for range 4 {
		backoff.Failed()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if backoff.Wait(ctx, make(chan time.Time)) {
		t.Fatal("wait reported a tick after cancellation")
	}
}
