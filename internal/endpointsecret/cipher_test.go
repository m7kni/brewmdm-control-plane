package endpointsecret

import (
	"bytes"
	"context"
	"crypto/rand"
	"testing"
)

type syntheticDEKProvider struct{ key []byte }

func (provider syntheticDEKProvider) WithDEK(_ context.Context, use func([]byte) error) error {
	copyOfKey := append([]byte(nil), provider.key...)
	defer clear(copyOfKey)
	return use(copyOfKey)
}

func TestAESGCMCipherEncryptsAtRestAndAuthenticatesRevision(t *testing.T) {
	t.Parallel()

	cipher, err := NewAESGCMCipher(syntheticDEKProvider{key: bytes.Repeat([]byte{0x79}, 32)}, rand.Reader)
	if err != nil {
		t.Fatalf("NewAESGCMCipher() error = %v", err)
	}
	marker := []byte("BREWMDM_SYNTHETIC_SECRET_AT_REST_79")
	revision := "55555555-5555-4555-8555-555555555555"
	sealed, err := cipher.Seal(context.Background(), revision, marker)
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	durable := bytes.Join([][]byte{sealed.Nonce, sealed.Ciphertext, sealed.Tag}, nil)
	if bytes.Contains(durable, marker) {
		t.Fatal("sealed at-rest representation contains the plaintext marker")
	}
	opened, err := cipher.Open(context.Background(), revision, sealed)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if !bytes.Equal(opened, marker) {
		t.Fatalf("Open() = %q, want exact synthetic marker", opened)
	}
	clear(opened)
	if _, err := cipher.Open(context.Background(), "66666666-6666-4666-8666-666666666666", sealed); err == nil {
		t.Fatal("Open() accepted ciphertext under a different revision identity")
	}
}
