package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestFileVaultCiphertextsBindPurposeAndRecord(t *testing.T) {
	instance, _ := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	record, _ := ParseRecordIdentity("22222222-2222-4222-8222-222222222222")
	other, _ := ParseRecordIdentity("33333333-3333-4333-8333-333333333333")
	key := bytes.Repeat([]byte{0x41}, KeyBytes)
	plain := []byte(`{"v":1,"deviceChannelId":"device-one","prkGeneration":1,"prk":"TEST"}`)
	sealed, err := sealFileVault(bytes.NewReader(bytes.Repeat([]byte{0x52}, nonceBytes*3)), key, instance, record, MDMFileVaultPRKCiphertextV1, plain)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openFileVault(key, instance, record, MDMFileVaultPRKCiphertextV1, sealed)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("open: %v", err)
	}
	clear(opened)
	if _, err := openFileVault(key, instance, other, MDMFileVaultPRKCiphertextV1, sealed); err == nil {
		t.Fatal("record swap opened")
	}
	for _, purpose := range []AADPurpose{MDMFileVaultEscrowKeyCiphertextV1, MDMSealedCommandBodyCiphertextV1} {
		if _, err := openFileVault(key, instance, record, purpose, sealed); err == nil {
			t.Fatalf("purpose swap %d opened", purpose)
		}
	}
	if _, err := openEndpointSecret(key, instance, record, SealedEndpointSecret(sealed)); err == nil {
		t.Fatal("PRK ciphertext opened as endpoint secret")
	}
	endpoint, err := sealEndpointSecret(bytes.NewReader(bytes.Repeat([]byte{0x53}, nonceBytes)), key, instance, record, plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openFileVault(key, instance, record, MDMFileVaultPRKCiphertextV1, SealedFileVaultSecret(endpoint)); err == nil {
		t.Fatal("endpoint secret opened as PRK")
	}
	sealed.DEKGeneration = 2
	if _, err := openFileVault(key, instance, record, MDMFileVaultPRKCiphertextV1, sealed); err == nil {
		t.Fatal("wrong generation opened")
	}
}

func TestFileVaultPRKBindingMismatch(t *testing.T) {
	plain := []byte("TEST")
	binding, err := fileVaultPRKBinding("device-one", 1, plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseFileVaultPRKBinding("device-two", 1, binding); err == nil {
		t.Fatal("wrong device accepted")
	}
	if _, err := parseFileVaultPRKBinding("device-one", 2, binding); err == nil {
		t.Fatal("wrong generation accepted")
	}
	got, err := parseFileVaultPRKBinding("device-one", 1, binding)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("binding open: %v", err)
	}
	clear(got)

	// This decodes to the same binding and reaches the canonical comparison.
	// It must still be refused without returning a key.
	nonCanonical := append(bytes.Clone(binding), '\n')
	if got, err := parseFileVaultPRKBinding("device-one", 1, nonCanonical); !errors.Is(err, ErrEnvelopeUnavailable) || got != nil {
		t.Fatalf("non-canonical binding returned key=%t, err=%v", got != nil, err)
	}
}
