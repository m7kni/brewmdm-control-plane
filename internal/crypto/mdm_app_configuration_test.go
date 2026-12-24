package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/google/uuid"
)

func TestAppConfigurationSealBindsBundleAndRevision(t *testing.T) {
	t.Parallel()
	instance, err := ParseInstanceIdentity(uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	binding := func(bundle string, revision int64) []byte {
		t.Helper()
		aad, err := appConfigurationAAD(instance, bundle, revision)
		if err != nil {
			t.Fatal(err)
		}
		return aad
	}
	key := bytes.Repeat([]byte{0x41}, KeyBytes)
	raw := []byte(`<plist version="1.0"><dict/></plist>`)
	aad := binding("com.example.app", 1)
	sealed, err := sealSecretUnderAAD(rand.Reader, key, aad, raw)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := openSecretUnderAAD(key, aad, sealed); err != nil || !bytes.Equal(plain, raw) {
		t.Fatal("exact app revision did not open")
	}
	for _, other := range [][]byte{binding("com.example.other", 1), binding("com.example.app", 2)} {
		if plain, err := openSecretUnderAAD(key, other, sealed); err == nil || len(plain) != 0 {
			t.Fatal("configuration opened outside its bundle and revision")
		}
	}
}
