package advisory

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func TestNewRuntimeUsesConfiguredAdvisoryEndpoints(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	configured := config.AdvisoryConfig{
		OSVBaseURL:  "https://osv.example.test",
		NVDBaseURL:  "https://nvd.example.test",
		EPSSBaseURL: "https://epss.example.test/data/v1/epss",
		KEVBaseURL:  "https://kev.example.test/feed.json",
	}
	runtime, err := NewRuntime(ctx, nil, configured)
	if err != nil {
		t.Fatalf("NewRuntime() error = %v", err)
	}

	routed, ok := runtime.Service.provider.(*routedProvider)
	if !ok {
		t.Fatalf("runtime provider = %T, want routedProvider", runtime.Service.provider)
	}
	osv, ok := routed.byEcosystem["OSS-Fuzz"].(*osvProvider)
	if !ok || osv.baseURL.String() != configured.OSVBaseURL {
		t.Fatalf("OSV base URL = %#v, want %q", osv, configured.OSVBaseURL)
	}
	nvd, ok := routed.byEcosystem["CPE"].(*nvdProvider)
	if !ok || nvd.base.String() != configured.NVDBaseURL {
		t.Fatalf("NVD base URL = %#v, want %q", nvd, configured.NVDBaseURL)
	}
	enricher, ok := runtime.Service.enricher.(*publicExploitationEnricher)
	if !ok || enricher.epssEndpoint != configured.EPSSBaseURL || enricher.kevEndpoint != configured.KEVBaseURL {
		t.Fatalf("exploitation endpoints = %#v, want EPSS=%q KEV=%q", enricher, configured.EPSSBaseURL, configured.KEVBaseURL)
	}
}

func TestNewRuntimeDefaultsAndDisabledBehavior(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	defaults, err := NewRuntime(ctx, nil, config.AdvisoryConfig{})
	if err != nil {
		t.Fatalf("NewRuntime(defaults) error = %v", err)
	}
	routed, ok := defaults.Service.provider.(*routedProvider)
	if !ok {
		t.Fatalf("default runtime provider = %T, want routedProvider", defaults.Service.provider)
	}
	if got := routed.byEcosystem["OSS-Fuzz"].(*osvProvider).baseURL.String(); got != config.DefaultAdvisoryOSVBaseURL {
		t.Fatalf("default OSV base URL = %q, want %q", got, config.DefaultAdvisoryOSVBaseURL)
	}
	if got := routed.byEcosystem["CPE"].(*nvdProvider).base.String(); got != config.DefaultAdvisoryNVDBaseURL {
		t.Fatalf("default NVD base URL = %q, want %q", got, config.DefaultAdvisoryNVDBaseURL)
	}
	enricher := defaults.Service.enricher.(*publicExploitationEnricher)
	if enricher.epssEndpoint != config.DefaultAdvisoryEPSSBaseURL || enricher.kevEndpoint != config.DefaultAdvisoryKEVBaseURL {
		t.Fatalf("default exploitation endpoints = %#v", enricher)
	}

	// The runtime switch is read before every query: off contacts nothing
	// and reports the disabled state; on again reaches the routed providers.
	enabled := false
	switched, err := NewRuntime(ctx, nil, config.AdvisoryConfig{}, WithProviderSwitch(func(context.Context) bool { return enabled }))
	if err != nil {
		t.Fatalf("NewRuntime(switched) error = %v", err)
	}
	provider, ok := switched.Service.provider.(*SwitchedProvider)
	if !ok {
		t.Fatalf("switched runtime provider = %T, want *SwitchedProvider", switched.Service.provider)
	}
	if _, ok := provider.on.(*routedProvider); !ok {
		t.Fatalf("switched provider on = %T, want routedProvider", provider.on)
	}
	result, err := provider.Query(ctx, nil)
	if err != nil || result.State != ProviderDisabled {
		t.Fatalf("switched-off provider result = %#v, %v", result, err)
	}
	calls := 0
	provider.on = providerFunc(func(context.Context, []MappedPackage) (ProviderResult, error) {
		calls++
		return ProviderResult{Provider: "multi", State: ProviderAvailable}, nil
	})
	if _, err := provider.Query(ctx, nil); err != nil || calls != 0 {
		t.Fatalf("switched-off provider contacted the providers %d times, %v", calls, err)
	}
	enabled = true
	if result, err := provider.Query(ctx, nil); err != nil || calls != 1 || result.State != ProviderAvailable {
		t.Fatalf("switched-on provider = %#v, calls %d, %v", result, calls, err)
	}
}

type providerFunc func(context.Context, []MappedPackage) (ProviderResult, error)

func (query providerFunc) Query(ctx context.Context, packages []MappedPackage) (ProviderResult, error) {
	return query(ctx, packages)
}
