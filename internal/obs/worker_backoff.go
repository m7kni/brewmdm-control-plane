package obs

import (
	"context"
	"time"
)

// WorkerBackoff paces a periodic worker through repeated failed ticks. The
// first failure retries on the next tick; each further consecutive failure
// doubles the ticks waited, up to a fixed bound, so a fault that repeats on one
// row cannot hot-loop and a persistent fault keeps being retried and reported.
// It counts ticks of the worker's own ticker, so a healthy worker keeps its
// exact cadence. It is owned by one worker goroutine.
type WorkerBackoff struct {
	maxTicks int
	failures int
}

// NewWorkerBackoff bounds the wait after repeated failures to maxTicks ticks.
func NewWorkerBackoff(maxTicks int) *WorkerBackoff {
	return &WorkerBackoff{maxTicks: max(maxTicks, 1)}
}

// Failed records one more consecutive failed tick.
func (backoff *WorkerBackoff) Failed() {
	if backoff.ticks() < backoff.maxTicks || backoff.failures == 0 {
		backoff.failures++
	}
}

// Succeeded ends a failure run: the next wait is one tick again.
func (backoff *WorkerBackoff) Succeeded() { backoff.failures = 0 }

func (backoff *WorkerBackoff) ticks() int {
	if backoff.failures <= 1 {
		return 1
	}
	return min(1<<(backoff.failures-1), backoff.maxTicks)
}

// Wait consumes the ticks the current failure run calls for. It returns false
// when ctx ends first.
func (backoff *WorkerBackoff) Wait(ctx context.Context, tick <-chan time.Time) bool {
	for range backoff.ticks() {
		select {
		case <-ctx.Done():
			return false
		case <-tick:
		}
	}
	return true
}
