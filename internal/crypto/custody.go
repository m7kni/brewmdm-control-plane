package crypto

import (
	"errors"
	"fmt"
)

// WrappingKey is a deployment key held outside PostgreSQL. It is intentionally
// value-only: implementations decide whether material is sourced from a KMS,
// secret manager, or a tightly permissioned local file.
type WrappingKey struct {
	Version  uint32
	Material []byte
}

// KeyCustody supplies only versioned deployment wrapping keys. It never
// exposes a convenience "decrypt anything" operation, which keeps AAD and
// record binding in the crypto domain.
type KeyCustody interface {
	CurrentWrappingKey() (WrappingKey, error)
	WrappingKey(uint32) (WrappingKey, error)
}

// StaticKeyCustody is an immutable exact-version custody implementation for
// deployment secrets already resolved by the process configuration boundary.
// It copies every key on ingress and egress and never accepts mutable aliases.
type StaticKeyCustody struct {
	current uint32
	keys    map[uint32][]byte
}

func NewStaticKeyCustody(current WrappingKey, historical ...WrappingKey) (*StaticKeyCustody, error) {
	if err := ValidateWrappingKey(current); err != nil {
		return nil, err
	}
	seen := map[uint32]struct{}{current.Version: {}}
	for _, key := range historical {
		if err := ValidateWrappingKey(key); err != nil {
			return nil, err
		}
		if key.Version >= current.Version {
			return nil, errors.New("historical wrapping key version must precede current")
		}
		if _, exists := seen[key.Version]; exists {
			return nil, errors.New("wrapping key version is duplicated")
		}
		seen[key.Version] = struct{}{}
	}
	custody := &StaticKeyCustody{current: current.Version, keys: make(map[uint32][]byte, len(historical)+1)}
	custody.keys[current.Version] = append([]byte(nil), current.Material...)
	for _, key := range historical {
		custody.keys[key.Version] = append([]byte(nil), key.Material...)
	}
	return custody, nil
}

func (custody *StaticKeyCustody) CurrentWrappingKey() (WrappingKey, error) {
	if custody == nil {
		return WrappingKey{}, errors.New("key custody is unavailable")
	}
	return custody.WrappingKey(custody.current)
}

func (custody *StaticKeyCustody) WrappingKey(version uint32) (WrappingKey, error) {
	if custody == nil || version == 0 {
		return WrappingKey{}, errors.New("key custody is unavailable")
	}
	material, ok := custody.keys[version]
	if !ok {
		return WrappingKey{}, errors.New("wrapping key version is unavailable")
	}
	return WrappingKey{Version: version, Material: append([]byte(nil), material...)}, nil
}

func (*StaticKeyCustody) String() string   { return "crypto.StaticKeyCustody([REDACTED])" }
func (*StaticKeyCustody) GoString() string { return "crypto.StaticKeyCustody([REDACTED])" }

func ValidateWrappingKey(key WrappingKey) error {
	if key.Version == 0 || len(key.Material) != KeyBytes {
		return errors.New("wrapping key is invalid")
	}
	return nil
}

func RequireWrappingKey(custody KeyCustody, version uint32) (WrappingKey, error) {
	if custody == nil || version == 0 {
		return WrappingKey{}, errors.New("key custody and version are required")
	}
	key, err := custody.WrappingKey(version)
	if err != nil {
		return WrappingKey{}, fmt.Errorf("load wrapping key: %w", err)
	}
	if key.Version != version {
		return WrappingKey{}, errors.New("key custody returned a mismatched version")
	}
	if err := ValidateWrappingKey(key); err != nil {
		return WrappingKey{}, err
	}
	key.Material = append([]byte(nil), key.Material...)
	return key, nil
}
