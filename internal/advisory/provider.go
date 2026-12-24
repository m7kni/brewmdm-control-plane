package advisory

import (
	"context"
	"errors"
	"net/http"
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

// ProviderConfig is the process-facing selection seam. The application owns
// parsing its deployment configuration; this package owns the closed values
// and makes disabled the only configuration that creates no HTTP client use.
type ProviderConfig struct {
	Enabled     bool
	Kind        string
	Endpoint    string
	MinInterval time.Duration
}

func NewConfiguredProvider(client *http.Client, config ProviderConfig) (Provider, error) {
	if !config.Enabled {
		return NewDisabledProvider(), nil
	}
	if config.Kind != "osv" {
		return nil, errors.New("advisory provider kind is invalid")
	}
	return NewOSVProvider(client, config.Endpoint, config.MinInterval)
}

type disabledProvider struct{}

// NewDisabledProvider supports deployments that must make zero outbound
// requests. It is a stateful result instead of an empty successful result.
func NewDisabledProvider() Provider { return disabledProvider{} }

func (disabledProvider) Query(context.Context, []MappedPackage) (ProviderResult, error) {
	return ProviderResult{Provider: "multi", State: ProviderDisabled, ProviderStates: map[string]ProviderState{"osv": ProviderDisabled, "nvd": ProviderDisabled, "epss": ProviderDisabled, "kev": ProviderDisabled}}, nil
}
