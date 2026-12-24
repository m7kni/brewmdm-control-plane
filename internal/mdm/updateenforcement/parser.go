package updateenforcement

import "sync"

// Parser memoises Parse by exact payload bytes for ONE operation (a cohort
// capture or publish). A preview or publish reads the same enforcement payload
// once per device, per pass and per helper; parsing each distinct payload once
// keeps a fleet-wide budget refusal inside the operation deadline. It never
// outlives the operation that created it, so it is not a cross-operation cache.
// The same input yields the same Enforcement and the same error as Parse. A
// nil *Parser is valid and parses every call afresh.
type Parser struct {
	mu      sync.Mutex
	results map[string]parseResult
}

// decodeEnforcement is the one decoding behind every Parser; tests count it.
var decodeEnforcement = Parse

type parseResult struct {
	value Enforcement
	err   error
}

// NewParser starts an operation-scoped memo; drop it when the operation ends.
func NewParser() *Parser { return &Parser{results: map[string]parseResult{}} }

// Parse is Parse, decoding each distinct payload at most once.
func (p *Parser) Parse(payload []byte) (Enforcement, error) {
	if p == nil {
		return decodeEnforcement(payload)
	}
	p.mu.Lock()
	result, ok := p.results[string(payload)]
	p.mu.Unlock()
	if !ok {
		result.value, result.err = decodeEnforcement(payload)
		p.mu.Lock()
		p.results[string(payload)] = result
		p.mu.Unlock()
	}
	value := result.value
	// Callers own their result: never share the build pointer between them.
	if value.TargetBuildVersion != nil {
		build := *value.TargetBuildVersion
		value.TargetBuildVersion = &build
	}
	return value, result.err
}

func (p *Parser) parsed(payload []byte) *Enforcement {
	value, err := p.Parse(payload)
	if err != nil {
		return nil
	}
	return &value
}
