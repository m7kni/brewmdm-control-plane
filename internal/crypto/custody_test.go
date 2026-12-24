package crypto_test

import (
	"bytes"
	"testing"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func TestStaticKeyCustodyResolvesImmutableExactVersions(t *testing.T) {
	t.Parallel()

	currentMaterial := bytes.Repeat([]byte{0x22}, brewcrypto.KeyBytes)
	oldMaterial := bytes.Repeat([]byte{0x11}, brewcrypto.KeyBytes)
	custody, err := brewcrypto.NewStaticKeyCustody(
		brewcrypto.WrappingKey{Version: 2, Material: currentMaterial},
		brewcrypto.WrappingKey{Version: 1, Material: oldMaterial},
	)
	if err != nil {
		t.Fatalf("NewStaticKeyCustody() error = %v", err)
	}
	clear(currentMaterial)
	clear(oldMaterial)

	current, err := custody.CurrentWrappingKey()
	if err != nil {
		t.Fatalf("CurrentWrappingKey() error = %v", err)
	}
	old, err := custody.WrappingKey(1)
	if err != nil {
		t.Fatalf("WrappingKey(1) error = %v", err)
	}
	if current.Version != 2 || !bytes.Equal(current.Material, bytes.Repeat([]byte{0x22}, brewcrypto.KeyBytes)) {
		t.Fatalf("current wrapping key = version %d material %x", current.Version, current.Material)
	}
	if old.Version != 1 || !bytes.Equal(old.Material, bytes.Repeat([]byte{0x11}, brewcrypto.KeyBytes)) {
		t.Fatalf("old wrapping key = version %d material %x", old.Version, old.Material)
	}
	clear(current.Material)
	again, err := custody.CurrentWrappingKey()
	if err != nil || !bytes.Equal(again.Material, bytes.Repeat([]byte{0x22}, brewcrypto.KeyBytes)) {
		t.Fatalf("mutating returned key changed custody: key %x error %v", again.Material, err)
	}
}

func TestStaticKeyCustodyRejectsHistoricalVersionAtOrAboveCurrent(t *testing.T) {
	t.Parallel()

	current := brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x22}, brewcrypto.KeyBytes)}
	future := brewcrypto.WrappingKey{Version: 3, Material: bytes.Repeat([]byte{0x33}, brewcrypto.KeyBytes)}
	if custody, err := brewcrypto.NewStaticKeyCustody(current, future); err == nil || custody != nil {
		t.Fatalf("NewStaticKeyCustody(current 2, historical 3) = %#v, %v; want rejection", custody, err)
	}
}
