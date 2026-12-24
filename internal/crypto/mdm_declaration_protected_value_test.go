package crypto

import (
	"bytes"
	"testing"
)

func testProtectedBinding() MDMDeclarationProtectedValueBinding {
	return MDMDeclarationProtectedValueBinding{
		ValueID: "22222222-2222-4222-8222-222222222222", DeclarationID: "33333333-3333-4333-8333-333333333333",
		RelayIndex: 1, Header: "Authorization",
	}
}

// The AAD binds the row, the declaration, the relay index and the header name.
// Mutation: dropping any one frame from declarationProtectedValueAAD lets the
// matching case below open.
func TestDeclarationProtectedValueOpensOnlyUnderItsWholeBinding(t *testing.T) {
	t.Parallel()
	instance, _ := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	otherInstance, _ := ParseInstanceIdentity("44444444-4444-4444-8444-444444444444")
	key := bytes.Repeat([]byte{0x41}, KeyBytes)
	plain := []byte("Bearer SYNTHETIC-RELAY-TOKEN")
	binding := testProtectedBinding()
	aad, err := declarationProtectedValueAAD(instance, binding)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealSecretUnderAAD(bytes.NewReader(bytes.Repeat([]byte{0x52}, nonceBytes)), key, aad, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed.Ciphertext, plain) {
		t.Fatal("ciphertext carries the plaintext")
	}
	same := binding
	same.Header = "AUTHORIZATION"
	for name, opens := range map[string]MDMDeclarationProtectedValueBinding{"exact": binding, "header case": same} {
		opened, err := openDeclarationProtectedValue(key, instance, SealedMDMDeclarationProtectedValue{Binding: opens, Sealed: sealed})
		if err != nil || !bytes.Equal(opened, plain) {
			t.Fatalf("%s: open = %q, %v", name, opened, err)
		}
	}
	for name, change := range map[string]func(*MDMDeclarationProtectedValueBinding){
		"another row":         func(b *MDMDeclarationProtectedValueBinding) { b.ValueID = "55555555-5555-4555-8555-555555555555" },
		"another declaration": func(b *MDMDeclarationProtectedValueBinding) { b.DeclarationID = "55555555-5555-4555-8555-555555555555" },
		"another relay":       func(b *MDMDeclarationProtectedValueBinding) { b.RelayIndex = 0 },
		"another header":      func(b *MDMDeclarationProtectedValueBinding) { b.Header = "Proxy-Authorization" },
		"negative relay":      func(b *MDMDeclarationProtectedValueBinding) { b.RelayIndex = -1 },
		"no header":           func(b *MDMDeclarationProtectedValueBinding) { b.Header = "" },
	} {
		moved := binding
		change(&moved)
		if _, err := openDeclarationProtectedValue(key, instance, SealedMDMDeclarationProtectedValue{Binding: moved, Sealed: sealed}); err == nil {
			t.Fatalf("%s opened", name)
		}
	}
	if _, err := openDeclarationProtectedValue(key, otherInstance, SealedMDMDeclarationProtectedValue{Binding: binding, Sealed: sealed}); err == nil {
		t.Fatal("another instance opened")
	}
	// Not through any other purpose, and not under the purpose without its binding.
	record, _ := ParseRecordIdentity(binding.ValueID)
	for _, purpose := range []AADPurpose{MDMFileVaultEscrowKeyCiphertextV1, MDMFileVaultPRKCiphertextV1, MDMSealedCommandBodyCiphertextV1, MDMDeclarationProtectedValueCiphertextV1} {
		if _, err := openFileVault(key, instance, record, purpose, sealed); err == nil {
			t.Fatalf("purpose %d opened", purpose)
		}
	}
	unbound, err := BuildAAD(instance, record, InitialDEKGeneration, MDMDeclarationProtectedValueCiphertextV1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openSecretUnderAAD(key, unbound, sealed); err == nil {
		t.Fatal("opened without the declaration, relay and header binding")
	}
	if _, err := openEndpointSecret(key, instance, record, SealedEndpointSecret(sealed)); err == nil {
		t.Fatal("protected value opened as an endpoint secret")
	}
}

func TestDeclarationProtectedValueAADIsDistinctFromEveryOtherPurpose(t *testing.T) {
	t.Parallel()
	instance, _ := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	record, _ := ParseRecordIdentity("22222222-2222-4222-8222-222222222222")
	own, err := BuildAAD(instance, record, InitialDEKGeneration, MDMDeclarationProtectedValueCiphertextV1)
	if err != nil {
		t.Fatal(err)
	}
	for purpose := OrganizationDEKEnvelopeV1; purpose < MDMDeclarationProtectedValueCiphertextV1; purpose++ {
		aad, err := BuildAAD(instance, record, InitialDEKGeneration, purpose)
		if err != nil {
			t.Fatalf("purpose %d: %v", purpose, err)
		}
		if bytes.Equal(aad, own) {
			t.Fatalf("purpose %d shares the protected value AAD", purpose)
		}
	}
}
