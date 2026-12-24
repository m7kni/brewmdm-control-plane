package crypto

import (
	"bytes"
	"testing"
)

func TestMDMBaselineBindingCiphertextBindsPurposeAndRecord(t *testing.T) {
	t.Parallel()
	instance, err := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	record, err := ParseRecordIdentity("22222222-2222-4222-8222-222222222222")
	if err != nil {
		t.Fatal(err)
	}
	other, err := ParseRecordIdentity("33333333-3333-4333-8333-333333333333")
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x41}, KeyBytes)
	plaintext := []byte("throwaway baseline binding")
	nonces := bytes.NewReader(bytes.Repeat([]byte{0x52}, nonceBytes*4))
	sealed, err := sealMDMBaselineBinding(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openMDMBaselineBinding(key, instance, record, sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open baseline binding = %q, %v", opened, err)
	}
	clear(opened)
	if _, err := openMDMBaselineBinding(key, instance, other, sealed); err == nil {
		t.Fatal("baseline binding opened for another record")
	}
	otherInstance, _ := ParseInstanceIdentity("44444444-4444-4444-8444-444444444444")
	if _, err := openMDMBaselineBinding(key, otherInstance, record, sealed); err == nil {
		t.Fatal("baseline binding opened for another instance")
	}
	tampered := sealed
	tampered.Ciphertext = append([]byte{sealed.Ciphertext[0] ^ 1}, sealed.Ciphertext[1:]...)
	if _, err := openMDMBaselineBinding(key, instance, record, tampered); err == nil {
		t.Fatal("tampered baseline binding opened")
	}

	// A binding is never an endpoint secret, and an endpoint secret is never a binding.
	if _, err := openEndpointSecret(key, instance, record, SealedEndpointSecret(sealed)); err == nil {
		t.Fatal("sealed baseline binding opened as an endpoint secret")
	}
	endpoint, err := sealEndpointSecret(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openMDMBaselineBinding(key, instance, record, SealedMDMBaselineBinding(endpoint)); err == nil {
		t.Fatal("endpoint secret ciphertext opened in the baseline binding domain")
	}
	// Nor in any other custody domain.
	if _, err := openMDMPushCredential(key, instance, record, SealedMDMPushCredential(sealed)); err == nil {
		t.Fatal("sealed baseline binding opened as a push credential")
	}
	if _, err := sealMDMBaselineBinding(nonces, key[:8], instance, record, plaintext); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := sealMDMBaselineBinding(nonces, key, instance, record, nil); err == nil {
		t.Fatal("empty plaintext accepted")
	}
}

func TestBaselineBindingAADPurposeIsDistinctFromEveryOtherPurpose(t *testing.T) {
	t.Parallel()
	instance, _ := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	record, _ := ParseRecordIdentity("22222222-2222-4222-8222-222222222222")
	binding, err := BuildAAD(instance, record, InitialDEKGeneration, MDMBaselineBindingCiphertextV1)
	if err != nil {
		t.Fatal(err)
	}
	for purpose := OrganizationDEKEnvelopeV1; purpose < MDMBaselineBindingCiphertextV1; purpose++ {
		aad, err := BuildAAD(instance, record, InitialDEKGeneration, purpose)
		if err != nil {
			t.Fatalf("purpose %d: %v", purpose, err)
		}
		if bytes.Equal(aad, binding) {
			t.Fatalf("purpose %d shares the baseline binding AAD", purpose)
		}
	}
	if _, err := BuildAAD(instance, record, InitialDEKGeneration, aadPurposeEnd); err == nil {
		t.Fatal("purpose beyond the vocabulary accepted")
	}
}
