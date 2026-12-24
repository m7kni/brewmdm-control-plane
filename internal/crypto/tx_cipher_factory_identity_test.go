package crypto_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// This needs neither a database/envelope nor an ADE token. In particular a
// process can validate construction before any credential has been uploaded.
func TestTxCipherFactoryInstanceMetadata(t *testing.T) {
	var absent *brewcrypto.TxCipherFactory
	if absent.InstanceID() != "" || new(brewcrypto.TxCipherFactory).InstanceID() != "" {
		t.Fatal("uninitialized factory reported an instance")
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x51}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	first, second := uuid.NewString(), uuid.NewString()
	for _, instance := range []string{first, second} {
		factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
		if err != nil {
			t.Fatal(err)
		}
		if factory.InstanceID() != instance {
			t.Fatal("configured factory did not report its exact instance")
		}
		copyFactory := *factory
		if copyFactory.InstanceID() != instance {
			t.Fatal("configuration copy changed instance metadata")
		}
	}
}
