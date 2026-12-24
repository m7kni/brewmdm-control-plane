package advisory

import (
	"context"
	"errors"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

const (
	osvProductionEndpoint   = config.DefaultAdvisoryOSVBaseURL
	nvdProductionEndpoint   = config.DefaultAdvisoryNVDBaseURL
	epssProductionEndpoint  = config.DefaultAdvisoryEPSSBaseURL
	kevProductionEndpoint   = config.DefaultAdvisoryKEVBaseURL
	osvMinimumInterval      = time.Second
	nvdMinimumInterval      = 6 * time.Second // The NVD asks for this with or without an API key.
	osvRequestTimeout       = 30 * time.Second
	advisoryRefreshInterval = 24 * time.Hour
	advisoryRefreshSpacing  = 15 * time.Minute
)

// Runtime is the process-facing provider composition. It keeps production
// endpoints as defaults; process configuration may override them only in the
// test environment. Whether the providers are contacted is a runtime switch
// (WithProviderSwitch) read before every query.
type Runtime struct {
	Service   *Service
	Scheduler *RefreshScheduler
	Catalogue Catalogue
}

// RuntimeOption adjusts NewRuntime composition.
type RuntimeOption func(*runtimeOptions)

type runtimeOptions struct {
	enabled func(context.Context) bool
}

// WithProviderSwitch makes every provider query ask enabled first. A query
// made while it answers false contacts no provider and reports the disabled
// state, exactly as a process composed without providers did. Without the
// option the providers are always on, which is the shipped default.
func WithProviderSwitch(enabled func(context.Context) bool) RuntimeOption {
	return func(options *runtimeOptions) { options.enabled = enabled }
}

func NewRuntime(ctx context.Context, pool *pgxpool.Pool, advisoryConfig config.AdvisoryConfig, options ...RuntimeOption) (*Runtime, error) {
	var selected runtimeOptions
	for _, option := range options {
		option(&selected)
	}
	var provider Provider
	var enricher ExploitationEnricher
	var err error
	{
		if advisoryConfig.OSVBaseURL == "" {
			advisoryConfig.OSVBaseURL = osvProductionEndpoint
		}
		if advisoryConfig.NVDBaseURL == "" {
			advisoryConfig.NVDBaseURL = nvdProductionEndpoint
		}
		if advisoryConfig.EPSSBaseURL == "" {
			advisoryConfig.EPSSBaseURL = epssProductionEndpoint
		}
		if advisoryConfig.KEVBaseURL == "" {
			advisoryConfig.KEVBaseURL = kevProductionEndpoint
		}
		osv, osvErr := NewOSVProvider(&http.Client{Transport: obs.OutboundTransport(nil), Timeout: osvRequestTimeout}, advisoryConfig.OSVBaseURL, osvMinimumInterval)
		nvd, nvdErr := NewNVDProvider(&http.Client{Transport: obs.OutboundTransport(nil), Timeout: osvRequestTimeout}, advisoryConfig.NVDBaseURL, nvdMinimumInterval)
		if osvErr != nil || nvdErr != nil {
			return nil, errors.Join(osvErr, nvdErr)
		}
		if pool != nil {
			nvd.(*nvdProvider).answers = storedAnswers{pool: pool, ecosystem: "CPE"}
		}
		provider, err = NewRoutedProvider(map[string]Provider{osvFormulaEcosystem: osv, "CPE": nvd})
		if err != nil {
			return nil, err
		}
		if selected.enabled != nil {
			provider = &SwitchedProvider{enabled: selected.enabled, on: provider, off: NewDisabledProvider()}
		}
		enricher, err = NewPublicExploitationEnricher(&http.Client{Transport: obs.OutboundTransport(nil), Timeout: osvRequestTimeout}, advisoryConfig.EPSSBaseURL, advisoryConfig.KEVBaseURL)
		if err != nil {
			return nil, err
		}
	}
	catalogue, err := LoadReviewedCatalogue(reviewedCatalogueJSON)
	if err != nil {
		return nil, err
	}
	mapper, err := NewCatalogueMapper(catalogue)
	if err != nil {
		return nil, err
	}
	service := NewServiceWithEnricher(pool, catalogueMapperWithCasks{formula: mapper}, provider, enricher)
	scheduler := NewRefreshScheduler(ctx, service).WithMinimumSpacing(advisoryRefreshSpacing)
	return &Runtime{Service: service, Scheduler: scheduler, Catalogue: catalogue}, nil
}

// RunPeriodicRefresh schedules the daily refresh until ctx ends: at once when
// none is stored, otherwise a day after the last stored one. It comes back sooner
// while the NVD owes answers (untilRefreshDue). The process runs it
// with its other scheduled work. A refresh that an inventory upload asks for does
// not pass through here: it runs on the node that took the upload.
func (runtime *Runtime) RunPeriodicRefresh(ctx context.Context) error {
	if runtime == nil || runtime.Service == nil || runtime.Service.pool == nil {
		return errors.New("advisory periodic scheduler configuration is invalid")
	}
	return runtime.Scheduler.RunPeriodic(ctx, advisoryRefreshSpacing, runtime.Service.untilRefreshDue)
}

// SwitchedProvider asks its switch before every query: on, it queries the
// public providers; off, it contacts nothing and reports the disabled state.
// The exploitation enricher runs only after an available provider result, so
// it needs no switch of its own.
type SwitchedProvider struct {
	enabled func(context.Context) bool
	on      Provider
	off     Provider
}

// Query implements Provider.
func (provider *SwitchedProvider) Query(ctx context.Context, packages []MappedPackage) (ProviderResult, error) {
	if provider == nil || provider.enabled == nil || provider.on == nil || provider.off == nil {
		return NewDisabledProvider().Query(ctx, packages)
	}
	if !provider.enabled(ctx) {
		return provider.off.Query(ctx, packages)
	}
	return provider.on.Query(ctx, packages)
}
