package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
)

// SealedEndpointSecret maps to one immutable endpoint_secret_revisions row.
// Its AAD binds the instance, revision identity, fixed purpose, and DEK
// generation; callers persist ciphertext components only.
type SealedEndpointSecret struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

func sealEndpointSecret(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, plaintext []byte) (SealedEndpointSecret, error) {
	if random == nil || len(dek) != KeyBytes || len(plaintext) == 0 {
		return SealedEndpointSecret{}, errors.New("valid random source, DEK, and endpoint secret are required")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, EndpointSecretCiphertextV1)
	if err != nil {
		return SealedEndpointSecret{}, fmt.Errorf("build endpoint secret AAD: %w", err)
	}
	gcm, err := endpointSecretGCM(dek)
	if err != nil {
		return SealedEndpointSecret{}, err
	}
	nonce := make([]byte, nonceBytes)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return SealedEndpointSecret{}, fmt.Errorf("generate endpoint secret nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(sealed)
	if len(sealed) <= tagBytes {
		return SealedEndpointSecret{}, errors.New("unexpected endpoint secret ciphertext size")
	}
	boundary := len(sealed) - tagBytes
	return SealedEndpointSecret{
		DEKGeneration: uint32(InitialDEKGeneration),
		AADVersion:    1,
		Nonce:         nonce,
		Ciphertext:    append([]byte(nil), sealed[:boundary]...),
		Tag:           append([]byte(nil), sealed[boundary:]...),
	}, nil
}

func openEndpointSecret(dek []byte, instance InstanceIdentity, record RecordIdentity, sealed SealedEndpointSecret) ([]byte, error) {
	if len(dek) != KeyBytes || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, errors.New("endpoint secret ciphertext is invalid")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, EndpointSecretCiphertextV1)
	if err != nil {
		return nil, fmt.Errorf("build endpoint secret AAD: %w", err)
	}
	gcm, err := endpointSecretGCM(dek)
	if err != nil {
		return nil, err
	}
	combined := make([]byte, 0, len(sealed.Ciphertext)+len(sealed.Tag))
	defer clear(combined)
	combined = append(combined, sealed.Ciphertext...)
	combined = append(combined, sealed.Tag...)
	plaintext, err := gcm.Open(nil, sealed.Nonce, combined, aad)
	if err != nil || len(plaintext) == 0 {
		clear(plaintext)
		return nil, errors.New("endpoint secret authentication failed")
	}
	return plaintext, nil
}

func endpointSecretGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create endpoint secret cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create endpoint secret GCM: %w", err)
	}
	return gcm, nil
}
