package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestEndpointSecretCiphertextBindsRevisionAndPurpose(t *testing.T) {
	instance, err := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	revision, err := ParseRecordIdentity("22222222-2222-4222-8222-222222222222")
	if err != nil {
		t.Fatal(err)
	}
	otherRevision, err := ParseRecordIdentity("33333333-3333-4333-8333-333333333333")
	if err != nil {
		t.Fatal(err)
	}
	dek := bytes.Repeat([]byte{0x79}, KeyBytes)
	sealed, err := sealEndpointSecret(rand.Reader, dek, instance, revision, []byte("synthetic-secret"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openEndpointSecret(dek, instance, revision, sealed)
	if err != nil || string(opened) != "synthetic-secret" {
		t.Fatalf("openEndpointSecret() = %q, %v", opened, err)
	}
	clear(opened)
	if _, err := openEndpointSecret(dek, instance, otherRevision, sealed); err == nil {
		t.Fatal("endpoint secret ciphertext opened under a different revision")
	}
	emailAAD, err := BuildAAD(instance, revision, InitialDEKGeneration, EmailIdentityCiphertextV1)
	if err != nil {
		t.Fatal(err)
	}
	secretAAD, err := BuildAAD(instance, revision, InitialDEKGeneration, EndpointSecretCiphertextV1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(emailAAD, secretAAD) {
		t.Fatal("endpoint secret and email identity purposes are not domain-separated")
	}
}
