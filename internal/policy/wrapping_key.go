package policy

import (
	"context"
	"crypto/sha256"
	"errors"
)

var errWrappingKeyUnavailable = errors.New("policy wrapping key is unavailable")

type WrappingKeyProvider interface {
	Active(ctx context.Context) (version uint32, key []byte, err error)
	Lookup(ctx context.Context, version uint32) ([]byte, error)
}

type staticWrappingKeyProvider struct {
	version uint32
	key     [sha256.Size]byte
}

func NewStaticWrappingKeyProvider(version uint32, key []byte) (WrappingKeyProvider, error) {
	if version == 0 || len(key) != sha256.Size {
		return nil, errWrappingKeyUnavailable
	}
	provider := &staticWrappingKeyProvider{version: version}
	copy(provider.key[:], key)
	return provider, nil
}

func (provider *staticWrappingKeyProvider) Active(ctx context.Context) (uint32, []byte, error) {
	if provider == nil || ctx == nil || provider.version == 0 {
		return 0, nil, errWrappingKeyUnavailable
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, errWrappingKeyUnavailable
	}
	return provider.version, append([]byte(nil), provider.key[:]...), nil
}

func (provider *staticWrappingKeyProvider) Lookup(ctx context.Context, version uint32) ([]byte, error) {
	if provider == nil || ctx == nil || version == 0 || version != provider.version {
		return nil, errWrappingKeyUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, errWrappingKeyUnavailable
	}
	return append([]byte(nil), provider.key[:]...), nil
}
