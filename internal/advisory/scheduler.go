package advisory

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// RefreshScheduler coalesces inventory-head advances. Refresh reads the whole
// current projection, so preserving each individual head notification would
// only duplicate provider traffic. Scheduling is deliberately asynchronous:
// the agent's inventory acknowledgement has already committed before this
// work starts.
type RefreshScheduler struct {
	ctx       context.Context
	refresher interface {
		Refresh(context.Context) (RefreshReceipt, error)
	}
	mu             sync.Mutex
	running        bool
	pending        bool
	minimumSpacing time.Duration
	lastStart      time.Time
}

// RunPeriodic is the inventory-independent trigger: it schedules a refresh each
// time one is due, until ctx ends. untilDue reads what is left of the interval
// from the last stored refresh, so neither a restart nor a move of the scheduled
// work to another node starts the interval again, and a refresh that any node
// stored in the meantime counts. A refresh that stored nothing, and a failed
// read, are tried again after retry, which is also the longest time between two
// reads. Schedule still coalesces with any
// concurrent inventory-head notification. Where several nodes serve one
// deployment, only the node that runs the scheduled work calls it.
func (scheduler *RefreshScheduler) RunPeriodic(ctx context.Context, retry time.Duration, untilDue func(context.Context) (time.Duration, error)) error {
	if scheduler == nil || scheduler.ctx == nil || scheduler.refresher == nil || ctx == nil || retry <= 0 || untilDue == nil {
		return errors.New("advisory periodic scheduler configuration is invalid")
	}
	for {
		wait, err := untilDue(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			obs.StartWorkerTick(ctx, obs.WorkerMaintenance).Failed(obs.WorkerCauseUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "the last advisory refresh could not be read; retrying soon")
			wait = retry
		} else if wait <= 0 {
			scheduler.Schedule()
		}
		// Read again after retry at the latest: a refresh that an inventory upload
		// asked for can bring the next one forward.
		wait = min(wait, retry)
		if wait <= 0 {
			wait = retry
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func NewRefreshScheduler(ctx context.Context, refresher interface {
	Refresh(context.Context) (RefreshReceipt, error)
}) *RefreshScheduler {
	return &RefreshScheduler{ctx: ctx, refresher: refresher}
}

// WithMinimumSpacing sets the minimum interval between refresh starts.
func (scheduler *RefreshScheduler) WithMinimumSpacing(spacing time.Duration) *RefreshScheduler {
	scheduler.mu.Lock()
	scheduler.minimumSpacing = spacing
	scheduler.mu.Unlock()
	return scheduler
}

func (scheduler *RefreshScheduler) Schedule() {
	if scheduler == nil || scheduler.ctx == nil || scheduler.refresher == nil || scheduler.ctx.Err() != nil {
		return
	}
	scheduler.mu.Lock()
	scheduler.pending = true
	if scheduler.running {
		scheduler.mu.Unlock()
		return
	}
	scheduler.running = true
	scheduler.mu.Unlock()
	go scheduler.run()
}

func (scheduler *RefreshScheduler) Running() bool {
	if scheduler == nil {
		return false
	}
	scheduler.mu.Lock()
	defer scheduler.mu.Unlock()
	return scheduler.running
}

func (scheduler *RefreshScheduler) run() {
	for {
		scheduler.mu.Lock()
		if scheduler.ctx.Err() != nil || !scheduler.pending {
			scheduler.running = false
			scheduler.mu.Unlock()
			return
		}
		wait := time.Until(scheduler.lastStart.Add(scheduler.minimumSpacing))
		if !scheduler.lastStart.IsZero() && wait > 0 {
			scheduler.mu.Unlock()
			timer := time.NewTimer(wait)
			select {
			case <-scheduler.ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
			continue
		}
		scheduler.pending = false
		scheduler.lastStart = time.Now()
		scheduler.mu.Unlock()
		_, err := scheduler.refresher.Refresh(scheduler.ctx)
		if err != nil && scheduler.ctx.Err() == nil {
			obs.StartWorkerTick(scheduler.ctx, obs.WorkerMaintenance).Failed(obs.WorkerCauseUnavailable)
			obs.Logger(scheduler.ctx).WarnContext(scheduler.ctx, "advisory refresh failed", "error.cause", failureStage(err))
		}
	}
}
