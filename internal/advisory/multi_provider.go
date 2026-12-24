package advisory

import (
	"context"
	"errors"
	"maps"
	"sort"
	"sync"
)

type routedProvider struct{ byEcosystem map[string]Provider }

var providerNameByEcosystem = map[string]string{
	"CPE":               "nvd",
	osvFormulaEcosystem: "osv",
}

func NewRoutedProvider(byEcosystem map[string]Provider) (Provider, error) {
	if len(byEcosystem) == 0 {
		return nil, errors.New("advisory provider routes are required")
	}
	routes := make(map[string]Provider, len(byEcosystem))
	for ecosystem, provider := range byEcosystem {
		if _, ok := providerNameByEcosystem[ecosystem]; !ok || provider == nil {
			return nil, errors.New("advisory provider route is invalid")
		}
		routes[ecosystem] = provider
	}
	return &routedProvider{byEcosystem: routes}, nil
}

func (provider *routedProvider) Query(ctx context.Context, packages []MappedPackage) (ProviderResult, error) {
	grouped := make(map[string][]MappedPackage)
	for _, pkg := range packages {
		if _, ok := provider.byEcosystem[pkg.Identity.Ecosystem]; !ok {
			return ProviderResult{}, errors.New("mapped package has no provider route")
		}
		grouped[pkg.Identity.Ecosystem] = append(grouped[pkg.Identity.Ecosystem], pkg)
	}
	result := ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: map[string]ProviderState{}, Incomplete: map[PackageIdentity]struct{}{}}
	ecosystems := make([]string, 0, len(provider.byEcosystem))
	for ecosystem := range provider.byEcosystem {
		ecosystems = append(ecosystems, ecosystem)
	}
	sort.Strings(ecosystems)
	// The sources are independent services, each with its own request pace, so
	// they share the caller's time. The merge keeps the ecosystem order.
	type answer struct {
		part ProviderResult
		err  error
	}
	answers := make([]answer, len(ecosystems))
	var pending sync.WaitGroup
	for index, ecosystem := range ecosystems {
		pending.Go(func() {
			answers[index].part, answers[index].err = provider.byEcosystem[ecosystem].Query(ctx, grouped[ecosystem])
		})
	}
	pending.Wait()
	for index, ecosystem := range ecosystems {
		providerName := providerNameByEcosystem[ecosystem]
		part, err := answers[index].part, answers[index].err
		if err != nil || part.Provider != "" && part.Provider != providerName {
			result.ProviderStates[providerName] = ProviderUnavailable
			result.State = ProviderUnavailable
			continue
		}
		result.ProviderStates[providerName] = part.State
		if part.State == ProviderUnavailable {
			result.State = ProviderUnavailable
		} else if part.State == ProviderDisabled && result.State == ProviderAvailable {
			result.State = ProviderDisabled
		}
		result.Findings = append(result.Findings, part.Findings...)
		maps.Copy(result.Incomplete, part.Incomplete)
	}
	return result, nil
}
