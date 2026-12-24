package mdm

import (
	"errors"
	"sync"

	"github.com/google/uuid"
)

// ErrTargetDeferred is returned alone after a complete scan with one or
// more failed transactions. A failed scan always returns its own error.
var ErrTargetDeferred error = &targetFailures{errors.New("MDM maintenance deferred work for an enrolment")}

// TargetFailures marks a completed scan without losing the individual
// causes needed by callers. A scan that also failed returns its own error.
func TargetFailures(cause error) error {
	if cause == nil {
		return nil
	}
	return &targetFailures{cause}
}

type targetFailures struct{ error }

func (*targetFailures) deferredTarget() {}
func (e *targetFailures) Unwrap() error { return e.error }

// IsTargetDeferred deliberately does not unwrap a join with a shared failure.
func IsTargetDeferred(err error) bool {
	_, ok := err.(interface{ deferredTarget() })
	return ok
}

// EnrolmentRetries belongs to one scheduled job. The runner owns the clock
// and the device read can inspect pending retries concurrently. No error text
// or device data is kept. A restart or lease transfer allows an early retry.
type EnrolmentRetries struct {
	mu              sync.Mutex
	tick, passStart uint64
	failed          map[uuid.UUID]retry
}

type retry struct{ due, delay, seen uint64 }

// Advance ticks once per page. Forget targets only after a complete pass
// missed them. Large fleets can take longer than the retry delay to get
// back to an enrolment, and the warning still belongs on that record.
func (r *EnrolmentRetries) Advance(firstPage bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tick++
	if firstPage {
		for id, state := range r.failed {
			if state.seen < r.passStart {
				delete(r.failed, id)
			}
		}
		r.passStart = r.tick
	}
}

// Paused lists targets to exclude before a bounded query takes its first
// page. Each excluded enrolment is still pending until its next due pass.
func (r *EnrolmentRetries) Paused() []uuid.UUID {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var paused []uuid.UUID
	for id, state := range r.failed {
		if state.due > r.tick {
			state.seen = r.tick
			r.failed[id] = state
			paused = append(paused, id)
		}
	}
	return paused
}

// Ready leaves one, two, four and then five ticks between failures.
func (r *EnrolmentRetries) Ready(id uuid.UUID) bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	state, ok := r.failed[id]
	if ok {
		state.seen = r.tick
		r.failed[id] = state
	}
	return state.due <= r.tick
}

func (r *EnrolmentRetries) Record(id uuid.UUID, failed bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !failed {
		delete(r.failed, id)
		return
	}
	if r.failed == nil {
		r.failed = make(map[uuid.UUID]retry)
	}
	delay := min(5, max(1, r.failed[id].delay*2))
	r.failed[id] = retry{due: r.tick + delay, delay: delay, seen: r.tick}
}

func (r *EnrolmentRetries) Pending(id uuid.UUID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.failed[id]
	return ok
}

// Clear removes the local warning when this node loses the maintenance lease.
func (r *EnrolmentRetries) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failed = nil
}
