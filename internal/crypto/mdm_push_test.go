package crypto

import (
	"bytes"
	"testing"
)

func TestMDMPushCredentialCiphertextBindsPurposeAndRecord(t *testing.T) {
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
	plaintext := []byte("throwaway push credential")
	nonces := bytes.NewReader(bytes.Repeat([]byte{0x52}, nonceBytes*2))
	sealed, err := sealMDMPushCredential(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openMDMPushCredential(key, instance, record, sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open push credential = %q, %v", opened, err)
	}
	clear(opened)
	if _, err := openMDMPushCredential(key, instance, other, sealed); err == nil {
		t.Fatal("push credential opened for another record")
	}
	endpoint, err := sealEndpointSecret(nonces, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openMDMPushCredential(key, instance, record, SealedMDMPushCredential(endpoint)); err == nil {
		t.Fatal("endpoint secret ciphertext opened in the push credential domain")
	}
}
