package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"testing"
)

func TestEnvelopeCiphertextDoesNotOpenAcrossDEKGenerations(t *testing.T) {
	t.Parallel()

	instance, err := ParseInstanceIdentity("123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatalf("ParseInstanceIdentity() error = %v", err)
	}
	record, err := ParseRecordIdentity("123e4567-e89b-42d3-a456-426614174001")
	if err != nil {
		t.Fatalf("ParseRecordIdentity() error = %v", err)
	}
	key := bytes.Repeat([]byte{7}, KeyBytes)
	plaintext := bytes.Repeat([]byte{9}, KeyBytes)
	envelope, err := SealDEK(rand.Reader, key, instance, record, InitialDEKGeneration, 1, plaintext)
	if err != nil {
		t.Fatalf("SealDEK() error = %v", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher() error = %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM() error = %v", err)
	}
	aadGenerationOne := buildAADFrames(instance, record, InitialDEKGeneration, "brewmdm.organization-dek-envelope/v1")
	aadGenerationTwo := buildAADFrames(instance, record, InitialDEKGeneration+1, "brewmdm.organization-dek-envelope/v1")
	sealed := append(append([]byte(nil), envelope.Ciphertext...), envelope.Tag...)
	if _, err := gcm.Open(nil, envelope.Nonce, sealed, aadGenerationOne); err != nil {
		t.Fatalf("AES-GCM did not open ciphertext under its sealed DEK generation: %v", err)
	}
	if _, err := gcm.Open(nil, envelope.Nonce, sealed, aadGenerationTwo); err == nil {
		t.Fatal("AES-GCM accepted ciphertext authenticated under another DEK generation")
	}

	envelope.dekGeneration = InitialDEKGeneration + 1
	if _, err := OpenDEK(key, instance, record, envelope); err == nil {
		t.Fatal("OpenDEK() accepted an unsupported DEK generation")
	}
}

func TestEnvelopeRejectsUnsupportedDEKGeneration(t *testing.T) {
	t.Parallel()

	instance, _ := ParseInstanceIdentity("123e4567-e89b-42d3-a456-426614174000")
	record, _ := ParseRecordIdentity("123e4567-e89b-42d3-a456-426614174001")
	_, err := SealDEK(rand.Reader, bytes.Repeat([]byte{7}, KeyBytes), instance, record, InitialDEKGeneration+1, 1, bytes.Repeat([]byte{9}, KeyBytes))
	if err == nil {
		t.Fatal("SealDEK() accepted an unsupported DEK generation")
	}
}
