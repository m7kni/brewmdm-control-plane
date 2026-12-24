package policy

import (
	"context"
	"crypto/sha256"
	"testing"
)

func TestStaticWrappingKeyProviderOwnsKeyMaterialAndFailsUnknownVersionsClosed(t *testing.T) {
	input := make([]byte, sha256.Size)
	for index := range input {
		input[index] = byte(index + 1)
	}
	want := append([]byte(nil), input...)

	provider, err := NewStaticWrappingKeyProvider(1, input)
	if err != nil {
		t.Fatalf("NewStaticWrappingKeyProvider() error = %v", err)
	}
	input[0] = 0

	version, active, err := provider.Active(context.Background())
	if err != nil {
		t.Fatalf("Active() error = %v", err)
	}
	if version != 1 || string(active) != string(want) {
		t.Fatalf("Active() version=%d key changed=%t", version, string(active) != string(want))
	}
	active[0] = 0

	lookedUp, err := provider.Lookup(context.Background(), version)
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if string(lookedUp) != string(want) {
		t.Fatal("provider returned aliased wrapping-key material")
	}
	if _, err := provider.Lookup(context.Background(), version+1); err == nil {
		t.Fatal("Lookup() accepted an unknown wrapping-key version")
	}
}

func TestStaticWrappingKeyProviderRejectsInvalidConstruction(t *testing.T) {
	for _, test := range []struct {
		name    string
		version uint32
		key     []byte
	}{
		{name: "zero version", key: make([]byte, sha256.Size)},
		{name: "short key", version: 1, key: make([]byte, sha256.Size-1)},
		{name: "long key", version: 1, key: make([]byte, sha256.Size+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewStaticWrappingKeyProvider(test.version, test.key); err == nil {
				t.Fatal("NewStaticWrappingKeyProvider() accepted invalid material")
			}
		})
	}
}
