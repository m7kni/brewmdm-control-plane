package advisory

import (
	"context"
	"time"
)

type ProviderState string

const (
	ProviderAvailable   ProviderState = "available"
	ProviderUnavailable ProviderState = "unavailable"
	ProviderDisabled    ProviderState = "disabled"
)

// MappedPackage is intentionally narrower than an inventory record. In
// particular it contains no device identifier, observation identifier, or
// endpoint-derived metadata, so a Provider cannot accidentally transmit them.
type MappedPackage struct {
	Identity PackageIdentity
	Mapping  Mapping
}

type Finding struct {
	AdvisoryID        string
	Severity          string
	AffectedRange     string
	FixedVersion      string
	Source            string
	Identity          PackageIdentity
	MappingConfidence MappingConfidence
	EPSSScore         *float64
	EPSSPercentile    *float64
	KnownExploited    *bool
	ExploitationAsOf  *time.Time
}

type ProviderResult struct {
	Provider       string
	State          ProviderState
	Findings       []Finding
	ProviderStates map[string]ProviderState
	// Incomplete marks coordinates with advisory records that cannot be
	// interpreted from the available inventory. Silence is not a pass.
	Incomplete map[PackageIdentity]struct{}
}

// Provider returns an explicit state. An unavailable provider is not a
// successful query with zero findings.
type Provider interface {
	Query(context.Context, []MappedPackage) (ProviderResult, error)
}

type disabledProvider struct{}

// NewDisabledProvider supports deployments that must make zero outbound
// requests. It is a stateful result instead of an empty successful result.
func NewDisabledProvider() Provider { return disabledProvider{} }

func (disabledProvider) Query(context.Context, []MappedPackage) (ProviderResult, error) {
	return ProviderResult{Provider: "multi", State: ProviderDisabled, ProviderStates: map[string]ProviderState{"osv": ProviderDisabled, "nvd": ProviderDisabled, "epss": ProviderDisabled, "kev": ProviderDisabled}}, nil
}
