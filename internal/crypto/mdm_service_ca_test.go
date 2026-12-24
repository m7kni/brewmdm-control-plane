package crypto

import (
	"bytes"
	"errors"
	"testing"
)

// The issuing key opens only for its own instance, record and purpose: never
// as a challenge, a push credential or an endpoint secret, nor any of those as
// the issuing key.
func TestMDMServiceCAKeyCiphertextBindsPurposeAndRecord(t *testing.T) {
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
	plaintext := []byte("throwaway issuing key bytes")
	nonces := bytes.NewReader(bytes.Repeat([]byte{0x52}, nonceBytes*4))
	sealed, err := sealMDMServiceCAKey(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openMDMServiceCAKey(key, instance, record, sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open service CA key = %q, %v", opened, err)
	}
	clear(opened)
	if _, err := openMDMServiceCAKey(key, instance, other, sealed); !errors.Is(err, ErrMDMServiceCAKeyRefused) {
		t.Fatal("service CA key opened for another record")
	}
	otherInstance, _ := ParseInstanceIdentity("44444444-4444-4444-8444-444444444444")
	if _, err := openMDMServiceCAKey(key, otherInstance, record, sealed); err == nil {
		t.Fatal("service CA key opened for another instance")
	}
	tampered := sealed
	tampered.Ciphertext = append([]byte{sealed.Ciphertext[0] ^ 1}, sealed.Ciphertext[1:]...)
	if _, err := openMDMServiceCAKey(key, instance, record, tampered); err == nil {
		t.Fatal("tampered service CA key opened")
	}
	if _, err := openMDMServiceCertificateChallenge(key, instance, record, SealedMDMServiceCertificateChallenge(sealed)); err == nil {
		t.Fatal("service CA key opened as a service certificate challenge")
	}
	if _, err := openMDMPushCredential(key, instance, record, SealedMDMPushCredential(sealed)); err == nil {
		t.Fatal("service CA key opened as a push credential")
	}
	challenge, err := sealMDMServiceCertificateChallenge(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openMDMServiceCAKey(key, instance, record, SealedMDMServiceCAKey(challenge)); err == nil {
		t.Fatal("service certificate challenge opened as the service CA key")
	}
	if _, err := sealMDMServiceCAKey(nonces, key[:8], instance, record, plaintext); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := sealMDMServiceCAKey(nonces, key, instance, record, nil); err == nil {
		t.Fatal("empty plaintext accepted")
	}
}

func TestServiceCAKeyAADPurposeIsDistinctFromEveryOtherPurpose(t *testing.T) {
	t.Parallel()
	instance, _ := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	record, _ := ParseRecordIdentity("22222222-2222-4222-8222-222222222222")
	own, err := BuildAAD(instance, record, InitialDEKGeneration, MDMServiceCAKeyCiphertextV1)
	if err != nil {
		t.Fatal(err)
	}
	for purpose := OrganizationDEKEnvelopeV1; purpose < aadPurposeEnd; purpose++ {
		if purpose == MDMServiceCAKeyCiphertextV1 {
			continue
		}
		aad, err := BuildAAD(instance, record, InitialDEKGeneration, purpose)
		if err != nil {
			t.Fatalf("purpose %d: %v", purpose, err)
		}
		if bytes.Equal(aad, own) {
			t.Fatalf("purpose %d shares the service CA key AAD", purpose)
		}
	}
	if _, err := BuildAAD(instance, record, InitialDEKGeneration, aadPurposeEnd); err == nil {
		t.Fatal("purpose beyond the vocabulary accepted")
	}
}
