package push

import (
	_ "embed"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

//go:embed push-retry-limits.v1.json
var retryLimitsJSON []byte

type limits struct {
	ProviderPauseSeconds int     `json:"providerPauseSeconds"`
	BaseBackoffSeconds   int     `json:"baseBackoffSeconds"`
	JitterFraction       float64 `json:"jitterFraction"`
}

var retryLimits = func() limits {
	var retryLimits limits
	if err := json.Unmarshal(retryLimitsJSON, &retryLimits); err != nil || retryLimits.ProviderPauseSeconds < 900 || retryLimits.BaseBackoffSeconds <= 0 || retryLimits.JitterFraction <= 0 || retryLimits.JitterFraction >= 1 {
		panic("invalid APNs retry limits")
	}
	return retryLimits
}()

func providerInterval() time.Duration {
	return time.Duration(retryLimits.ProviderPauseSeconds) * time.Second
}

// One dispatcher per server. Start with one real wake so a restart during
// an outage costs one probe. A pause never leases the rest of the queue.
type providerPause struct {
	mu               sync.Mutex
	healthy, probing bool
	next             time.Time
	now              func() time.Time
}

func (p *providerPause) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *providerPause) ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.healthy
}

func (p *providerPause) admit() (probe, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.healthy {
		return false, true
	}
	if p.probing || p.clock().Before(p.next) {
		return false, false
	}
	p.probing = true
	return true, true
}

// A token-specific rejection (including 410 or 429) proves reachability.
// A late success from a parallel send must never cancel another worker's pause.
func (p *providerPause) complete(probe bool, outcome Outcome, err error) bool {
	var failure *sendFailure
	outage := errors.As(err, &failure) && (failure.stage == "transport" || (failure.stage == "response" && ((!failure.providerReply && !outcome.isIncident()) || failure.status >= 500)))
	p.mu.Lock()
	defer p.mu.Unlock()
	if probe {
		p.probing = false
	}
	if outage {
		p.healthy = false
		p.next = p.clock().Add(providerInterval())
	} else if probe && (outcome == OutcomeDelivered || isProviderReply(err)) && !p.clock().Before(p.next) {
		p.healthy = true
	}
	return outage
}
