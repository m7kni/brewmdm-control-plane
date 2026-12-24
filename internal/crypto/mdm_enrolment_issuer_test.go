package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestMDMEnrolmentIssuerConnectionCiphertextBindsPurposeAndRecord(t *testing.T) {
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
	plaintext := []byte(`{"url":"http://ca.example.test/scep","caIdentifier":"","challenge":"throwaway"}`)
	nonces := bytes.NewReader(bytes.Repeat([]byte{0x52}, nonceBytes*4))
	sealed, err := sealMDMEnrolmentIssuerConnection(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed.Ciphertext, []byte("throwaway")) {
		t.Fatal("the sealed connection carries the challenge in clear")
	}
	opened, err := openMDMEnrolmentIssuerConnection(key, instance, record, sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open enrolment issuer connection = %q, %v", opened, err)
	}
	clear(opened)
	if _, err := openMDMEnrolmentIssuerConnection(key, instance, other, sealed); !errors.Is(err, ErrMDMEnrolmentIssuerConnectionRefused) {
		t.Fatal("enrolment issuer connection opened for another record")
	}
	otherInstance, _ := ParseInstanceIdentity("44444444-4444-4444-8444-444444444444")
	if _, err := openMDMEnrolmentIssuerConnection(key, otherInstance, record, sealed); err == nil {
		t.Fatal("enrolment issuer connection opened for another instance")
	}
	tampered := sealed
	tampered.Ciphertext = append([]byte{sealed.Ciphertext[0] ^ 1}, sealed.Ciphertext[1:]...)
	if _, err := openMDMEnrolmentIssuerConnection(key, instance, record, tampered); err == nil {
		t.Fatal("tampered enrolment issuer connection opened")
	}
	// The connection has its own purpose: it never opens as a service
	// certificate challenge, and such a challenge never opens as a connection.
	if _, err := openMDMServiceCertificateChallenge(key, instance, record, SealedMDMServiceCertificateChallenge(sealed)); err == nil {
		t.Fatal("sealed enrolment issuer connection opened as a service certificate challenge")
	}
	challenge, err := sealMDMServiceCertificateChallenge(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openMDMEnrolmentIssuerConnection(key, instance, record, SealedMDMEnrolmentIssuerConnection(challenge)); err == nil {
		t.Fatal("service certificate challenge ciphertext opened in the enrolment issuer connection domain")
	}
}
