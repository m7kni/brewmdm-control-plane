package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
)

func TestDeclarationAssetRevisionCustody(t *testing.T) {
	instance, err := ParseInstanceIdentity(uuid.New().String())
	if err != nil {
		t.Fatal(err)
	}
	binding := AssetRevisionBinding{RevisionID: uuid.New(), DeclarationID: uuid.New(), ContentType: "application/json"}
	old := WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x11}, KeyBytes)}
	current := WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x22}, KeyBytes)}
	original, err := NewStaticKeyCustody(old)
	if err != nil {
		t.Fatal(err)
	}
	fixture := []byte("synthetic private asset")
	actor := uuid.New()
	receiptSeed := uuid.New()
	receipt := sha256.Sum256(receiptSeed[:])
	mac, err := AssetRevisionSaveFingerprint(original, instance, binding, actor, receipt, []byte(`{}`), fixture)
	if err != nil {
		t.Fatal(err)
	}
	otherCustody, err := NewStaticKeyCustody(WrappingKey{Version: old.Version, Material: current.Material})
	if err != nil {
		t.Fatal(err)
	}
	other, err := AssetRevisionSaveFingerprint(otherCustody, instance, binding, actor, receipt, []byte(`{}`), fixture)
	if err != nil || mac == other {
		t.Fatal("save binding did not depend on the server key")
	}
	sealed, err := SealAssetRevision(rand.Reader, original, instance, binding, fixture)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed.Ciphertext, fixture) {
		t.Fatal("sealed storage contains fixture plaintext")
	}
	rotating, err := NewStaticKeyCustody(current, old)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := RewrapAssetRevision(rand.Reader, rotating, instance, binding, sealed.AssetRevisionKey)
	if err != nil || wrapped.Version != current.Version {
		t.Fatalf("asset revision did not rewrap to the current key: %v", err)
	}
	currentOnly, err := NewStaticKeyCustody(current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAssetRevision(currentOnly, instance, binding, sealed); err == nil {
		t.Fatal("old envelope opened without its wrapping key")
	}
	sealed.AssetRevisionKey = wrapped
	got, err := OpenAssetRevision(currentOnly, instance, binding, sealed)
	if err != nil || !bytes.Equal(got, fixture) {
		t.Fatal("rewrapped revision did not open to its exact original bytes")
	}
	clear(got)
	for name, wrong := range map[string]AssetRevisionBinding{
		"revision":    {RevisionID: uuid.New(), DeclarationID: binding.DeclarationID, ContentType: binding.ContentType},
		"declaration": {RevisionID: binding.RevisionID, DeclarationID: uuid.New(), ContentType: binding.ContentType},
		"media type":  {RevisionID: binding.RevisionID, DeclarationID: binding.DeclarationID, ContentType: "text/plain"},
		"reference":   {RevisionID: binding.RevisionID, DeclarationID: binding.DeclarationID, ContentType: binding.ContentType, ReferenceSHA256: sha256.Sum256([]byte(`{"Size":1}`))},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := OpenAssetRevision(currentOnly, instance, wrong, sealed); err == nil {
				t.Fatal("asset opened under the wrong binding")
			}
		})
	}
	sealed.Ciphertext[0] ^= 1
	if _, err := OpenAssetRevision(currentOnly, instance, binding, sealed); err == nil {
		t.Fatal("asset opened after stored ciphertext changed")
	}
}
