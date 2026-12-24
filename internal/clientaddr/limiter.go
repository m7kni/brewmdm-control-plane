package clientaddr

import (
	"sync"
	"time"
)

// Limiter counts attempts per key in a fixed window. It holds a bounded number
// of keys; when full it drops finished windows, then the oldest one.
type Limiter struct {
	mu       sync.Mutex
	attempts int
	window   time.Duration
	capacity int
	seen     map[string]window
}

type window struct {
	started time.Time
	count   int
}

// NewLimiter admits attempts per key in each window, tracking capacity keys.
func NewLimiter(attempts, windowSeconds, capacity int) *Limiter {
	return &Limiter{attempts: attempts, window: time.Duration(windowSeconds) * time.Second, capacity: capacity, seen: map[string]window{}}
}

// Take counts one attempt. It answers how long to wait when the window is spent.
func (l *Limiter) Take(key string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	current, present := l.seen[key]
	if !present || !current.started.Add(l.window).After(now) {
		if !present && len(l.seen) >= l.capacity {
			l.evict(now)
		}
		l.seen[key] = window{started: now, count: 1}
		return 0, true
	}
	if current.count >= l.attempts {
		return current.started.Add(l.window).Sub(now), false
	}
	current.count++
	l.seen[key] = current
	return 0, true
}

func (l *Limiter) evict(now time.Time) {
	var oldestKey string
	var oldest time.Time
	for key, current := range l.seen {
		if !current.started.Add(l.window).After(now) {
			delete(l.seen, key)
			continue
		}
		if oldest.IsZero() || current.started.Before(oldest) {
			oldestKey, oldest = key, current.started
		}
	}
	if len(l.seen) >= l.capacity {
		delete(l.seen, oldestKey)
	}
}
