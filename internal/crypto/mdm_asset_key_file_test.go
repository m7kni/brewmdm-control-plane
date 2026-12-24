package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMDMAssetKeyFileRefusesAmbiguousOrUnprotectedCustody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asset-key")
	encoded := func(fill byte) string {
		return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, KeyBytes))
	}
	old := fmt.Sprintf(`{"version":1,"key":%q}`, encoded(0x47))
	current := fmt.Sprintf(`{"version":2,"key":%q}`, encoded(0x59))
	valid := fmt.Sprintf(`{"current":%s,"previous":%s}`, current, old)
	if err := os.WriteFile(path, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadMDMAssetKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := keys.CurrentWrappingKey()
	if err != nil || newKey.Version != 2 || newKey.Material[0] != 0x59 {
		t.Fatal("unexpected active key")
	}
	priorKey, err := keys.WrappingKey(1)
	if err != nil || priorKey.Material[0] != 0x47 {
		t.Fatal("older key was not available during rotation")
	}
	for _, doc := range []string{
		fmt.Sprintf(`{"current":%s,"current":%s}`, current, old),
		fmt.Sprintf(`{"CURRENT":%s}`, current),
		fmt.Sprintf(`{"current":%s,"previous":%s}`, old, current),
		fmt.Sprintf(`{"current":%s,"previous":%s}`, current, current),
		fmt.Sprintf(`{"current":{"version":2,"version":3,"key":%q}}`, encoded(0x59)),
		fmt.Sprintf(`{"current":{"version":2,"key":%q,"key":%q}}`, encoded(0x59), encoded(0x47)),
		fmt.Sprintf(`{"current":{"version":2,"key":%q}}`, encoded(0x59)+"="),
		valid + `{}`, valid + string(bytes.Repeat([]byte{' '}, 4096)),
	} {
		if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		if keys, err := LoadMDMAssetKeys(path); keys != nil || !errors.Is(err, ErrEnvelopeUnavailable) {
			t.Fatal("asset key file accepted ambiguous custody or exposed an unexpected error")
		}
	}
	if err := os.WriteFile(path, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o400, 0o440, 0o600, 0o640} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if keys, err := LoadMDMAssetKeys(path); keys == nil || err != nil {
			t.Fatalf("asset key file rejected permitted mode %#o: %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o040, 0o644, 0o650, 0o660, 0o700} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if keys, err := LoadMDMAssetKeys(path); keys != nil || !errors.Is(err, ErrEnvelopeUnavailable) {
			t.Fatalf("asset key file accepted forbidden mode %#o or exposed an unexpected error", mode)
		}
	}
}
