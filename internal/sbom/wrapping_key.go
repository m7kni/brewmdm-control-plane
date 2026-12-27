package sbom

import (
	"context"
	"sync"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// StaticAttestationWrappingKeyProvider is an in-memory adapter for separately
// provisioned immutable SBOM wrapping keys. It owns its input and never returns
// its stored byte slices. It is not a policy-key adapter.
type StaticAttestationWrappingKeyProvider struct {
	mu        sync.RWMutex
	sourceID  string
	activeRef string
	keys      map[string][]byte
}

func NewStaticAttestationWrappingKeyProvider(sourceID, activeReference string, keys map[string][]byte) (*StaticAttestationWrappingKeyProvider, error) {
	if !canonicalid.Valid(sourceID) || !validReference(activeReference) || len(keys) == 0 {
		return nil, ErrAttestationUnavailable
	}
	owned := make(map[string][]byte, len(keys))
	for reference, material := range keys {
		if !validReference(reference) || len(material) != 32 {
			return nil, ErrAttestationUnavailable
		}
		owned[reference] = append([]byte(nil), material...)
	}
	if _, ok := owned[activeReference]; !ok {
		return nil, ErrAttestationUnavailable
	}
	return &StaticAttestationWrappingKeyProvider{sourceID: sourceID, activeRef: activeReference, keys: owned}, nil
}

func (provider *StaticAttestationWrappingKeyProvider) SourceID(ctx context.Context) (string, error) {
	if provider == nil || ctx == nil || ctx.Err() != nil {
		return "", ErrAttestationUnavailable
	}
	return provider.sourceID, nil
}

func (provider *StaticAttestationWrappingKeyProvider) Active(ctx context.Context) (string, []byte, error) {
	if provider == nil || ctx == nil || ctx.Err() != nil {
		return "", nil, ErrAttestationUnavailable
	}
	provider.mu.RLock()
	defer provider.mu.RUnlock()
	material, ok := provider.keys[provider.activeRef]
	if !ok || len(material) != 32 {
		return "", nil, ErrAttestationUnavailable
	}
	return provider.activeRef, append([]byte(nil), material...), nil
}

func (provider *StaticAttestationWrappingKeyProvider) Lookup(ctx context.Context, reference string) ([]byte, error) {
	if provider == nil || ctx == nil || ctx.Err() != nil || !validReference(reference) {
		return nil, ErrAttestationUnavailable
	}
	provider.mu.RLock()
	defer provider.mu.RUnlock()
	material, ok := provider.keys[reference]
	if !ok || len(material) != 32 {
		return nil, ErrAttestationUnavailable
	}
	return append([]byte(nil), material...), nil
}
