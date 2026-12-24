package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestMDMServiceCertificateChallengeCiphertextBindsPurposeAndRecord(t *testing.T) {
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
	plaintext := []byte("throwaway service certificate challenge")
	nonces := bytes.NewReader(bytes.Repeat([]byte{0x52}, nonceBytes*4))
	sealed, err := sealMDMServiceCertificateChallenge(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openMDMServiceCertificateChallenge(key, instance, record, sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open service certificate challenge = %q, %v", opened, err)
	}
	clear(opened)
	if _, err := openMDMServiceCertificateChallenge(key, instance, other, sealed); !errors.Is(err, ErrMDMServiceCertificateChallengeRefused) {
		t.Fatal("service certificate challenge opened for another record")
	}
	otherInstance, _ := ParseInstanceIdentity("44444444-4444-4444-8444-444444444444")
	if _, err := openMDMServiceCertificateChallenge(key, otherInstance, record, sealed); err == nil {
		t.Fatal("service certificate challenge opened for another instance")
	}
	tampered := sealed
	tampered.Ciphertext = append([]byte{sealed.Ciphertext[0] ^ 1}, sealed.Ciphertext[1:]...)
	if _, err := openMDMServiceCertificateChallenge(key, instance, record, tampered); err == nil {
		t.Fatal("tampered service certificate challenge opened")
	}

	// A binding is never an endpoint secret, and an endpoint secret is never a binding.
	if _, err := openEndpointSecret(key, instance, record, SealedEndpointSecret(sealed)); err == nil {
		t.Fatal("sealed service certificate challenge opened as an endpoint secret")
	}
	endpoint, err := sealEndpointSecret(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openMDMServiceCertificateChallenge(key, instance, record, SealedMDMServiceCertificateChallenge(endpoint)); err == nil {
		t.Fatal("endpoint secret ciphertext opened in the service certificate challenge domain")
	}
	// A challenge never opens as a baseline binding, nor a binding as a challenge.
	if _, err := openMDMBaselineBinding(key, instance, record, SealedMDMBaselineBinding(sealed)); err == nil {
		t.Fatal("sealed challenge opened as a baseline binding")
	}
	// Nor in any other custody domain.
	if _, err := openMDMPushCredential(key, instance, record, SealedMDMPushCredential(sealed)); err == nil {
		t.Fatal("sealed service certificate challenge opened as a push credential")
	}
	if _, err := sealMDMServiceCertificateChallenge(nonces, key[:8], instance, record, plaintext); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := sealMDMServiceCertificateChallenge(nonces, key, instance, record, nil); err == nil {
		t.Fatal("empty plaintext accepted")
	}
}

func TestServiceCertificateChallengeAADPurposeIsDistinctFromEveryOtherPurpose(t *testing.T) {
	t.Parallel()
	instance, _ := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	record, _ := ParseRecordIdentity("22222222-2222-4222-8222-222222222222")
	binding, err := BuildAAD(instance, record, InitialDEKGeneration, MDMServiceCertificateChallengeCiphertextV1)
	if err != nil {
		t.Fatal(err)
	}
	for purpose := OrganizationDEKEnvelopeV1; purpose < MDMServiceCertificateChallengeCiphertextV1; purpose++ {
		aad, err := BuildAAD(instance, record, InitialDEKGeneration, purpose)
		if err != nil {
			t.Fatalf("purpose %d: %v", purpose, err)
		}
		if bytes.Equal(aad, binding) {
			t.Fatalf("purpose %d shares the service certificate challenge AAD", purpose)
		}
	}
	if _, err := BuildAAD(instance, record, InitialDEKGeneration, aadPurposeEnd); err == nil {
		t.Fatal("purpose beyond the vocabulary accepted")
	}
}
