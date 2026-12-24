package crypto_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func TestEnvelopeRoundTripIsBoundToInstanceRecordAndPurpose(t *testing.T) {
	t.Parallel()

	instance, err := brewcrypto.ParseInstanceIdentity("123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatalf("ParseInstanceIdentity() error = %v", err)
	}
	record, err := brewcrypto.ParseRecordIdentity("123e4567-e89b-42d3-a456-426614174001")
	if err != nil {
		t.Fatalf("ParseRecordIdentity() error = %v", err)
	}
	wrappingKey := bytes.Repeat([]byte{7}, brewcrypto.KeyBytes)
	plaintext := bytes.Repeat([]byte{9}, brewcrypto.KeyBytes)

	envelope, err := brewcrypto.SealDEK(rand.Reader, wrappingKey, instance, record, brewcrypto.InitialDEKGeneration, 7, plaintext)
	if err != nil {
		t.Fatalf("SealDEK() error = %v", err)
	}
	got, err := brewcrypto.OpenDEK(wrappingKey, instance, record, envelope)
	if err != nil {
		t.Fatalf("OpenDEK() error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("OpenDEK() = %x, want %x", got, plaintext)
	}

	otherRecord, _ := brewcrypto.ParseRecordIdentity("123e4567-e89b-42d3-a456-426614174002")
	if _, err := brewcrypto.OpenDEK(wrappingKey, instance, otherRecord, envelope); err == nil {
		t.Fatal("OpenDEK() accepted substituted record identity")
	}
}

func TestEnvelopeRejectsMalformedMaterialAndWrongKey(t *testing.T) {
	t.Parallel()

	instance, _ := brewcrypto.ParseInstanceIdentity("123e4567-e89b-42d3-a456-426614174000")
	record, _ := brewcrypto.ParseRecordIdentity("123e4567-e89b-42d3-a456-426614174001")
	key := bytes.Repeat([]byte{1}, brewcrypto.KeyBytes)
	plaintext := bytes.Repeat([]byte{2}, brewcrypto.KeyBytes)
	envelope, err := brewcrypto.SealDEK(rand.Reader, key, instance, record, brewcrypto.InitialDEKGeneration, 1, plaintext)
	if err != nil {
		t.Fatalf("SealDEK() error = %v", err)
	}
	if _, err := brewcrypto.OpenDEK(bytes.Repeat([]byte{3}, brewcrypto.KeyBytes), instance, record, envelope); err == nil {
		t.Fatal("OpenDEK() accepted the wrong wrapping key")
	}
	envelope.Nonce = envelope.Nonce[:1]
	if _, err := brewcrypto.OpenDEK(key, instance, record, envelope); err == nil {
		t.Fatal("OpenDEK() accepted a malformed nonce")
	}
}

func TestEmailBlindIndexIsStableAndKeySeparated(t *testing.T) {
	t.Parallel()

	dek := bytes.Repeat([]byte{4}, brewcrypto.KeyBytes)
	first, err := brewcrypto.EmailBlindIndex(dek, []byte("admin@example.test"))
	if err != nil {
		t.Fatalf("EmailBlindIndex() error = %v", err)
	}
	second, err := brewcrypto.EmailBlindIndex(dek, []byte("admin@example.test"))
	if err != nil {
		t.Fatalf("EmailBlindIndex() repeat error = %v", err)
	}
	if !bytes.Equal(first[:], second[:]) {
		t.Fatal("EmailBlindIndex() was not stable")
	}
	other, err := brewcrypto.EmailBlindIndex(bytes.Repeat([]byte{5}, brewcrypto.KeyBytes), []byte("admin@example.test"))
	if err != nil {
		t.Fatalf("EmailBlindIndex() other key error = %v", err)
	}
	if bytes.Equal(first[:], other[:]) {
		t.Fatal("EmailBlindIndex() was not key separated")
	}
}

func TestMDMDestructivePINDigestIsStableBoundAndKeySeparated(t *testing.T) {
	t.Parallel()

	dek := bytes.Repeat([]byte{6}, brewcrypto.KeyBytes)
	binding := []byte("binding-one")
	digest := func(key, bind, pin []byte) [32]byte {
		t.Helper()
		value, err := brewcrypto.MDMDestructivePINDigest(key, bind, pin)
		if err != nil {
			t.Fatalf("MDMDestructivePINDigest() error = %v", err)
		}
		return value
	}
	first := digest(dek, binding, []byte("111111"))
	if first != digest(dek, binding, []byte("111111")) {
		t.Fatal("digest was not stable")
	}
	for name, other := range map[string][32]byte{
		"PIN":     digest(dek, binding, []byte("111112")),
		"binding": digest(dek, []byte("binding-two"), []byte("111111")),
		"DEK":     digest(bytes.Repeat([]byte{7}, brewcrypto.KeyBytes), binding, []byte("111111")),
		// The binding is length-prefixed, so moving bytes across the boundary
		// changes the digest.
		"boundary": digest(dek, []byte("binding-one1"), []byte("11111")),
	} {
		if other == first {
			t.Fatalf("digest ignored the %s", name)
		}
	}
	if _, err := brewcrypto.MDMDestructivePINDigest(dek, binding, nil); err == nil {
		t.Fatal("accepted an empty PIN")
	}
	if _, err := brewcrypto.MDMDestructivePINDigest(dek[:1], binding, []byte("111111")); err == nil {
		t.Fatal("accepted a short DEK")
	}
}
