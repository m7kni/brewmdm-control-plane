package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
)

// SealedMDMADEToken is the authenticated ciphertext representation of
// one immutable ADE token-and-metadata custody record.
type SealedMDMADEToken struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

func sealMDMADEToken(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, plaintext []byte) (SealedMDMADEToken, error) {
	if random == nil || len(dek) != KeyBytes || len(plaintext) == 0 || len(plaintext) > 65536 {
		return SealedMDMADEToken{}, errors.New("valid random source, DEK and ADE token are required")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMADETokenCiphertextV1)
	if err != nil {
		return SealedMDMADEToken{}, fmt.Errorf("build ADE token AAD: %w", err)
	}
	gcm, err := mdmADECredentialGCM(dek)
	if err != nil {
		return SealedMDMADEToken{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return SealedMDMADEToken{}, fmt.Errorf("generate ADE token nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(sealed)
	if len(sealed) <= gcm.Overhead() {
		return SealedMDMADEToken{}, errors.New("unexpected ADE token ciphertext size")
	}
	boundary := len(sealed) - gcm.Overhead()
	return SealedMDMADEToken{
		DEKGeneration: uint32(InitialDEKGeneration),
		AADVersion:    1,
		Nonce:         nonce,
		Ciphertext:    append([]byte(nil), sealed[:boundary]...),
		Tag:           append([]byte(nil), sealed[boundary:]...),
	}, nil
}

func openMDMADEToken(dek []byte, instance InstanceIdentity, record RecordIdentity, sealed SealedMDMADEToken) ([]byte, error) {
	if len(dek) != KeyBytes || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Ciphertext) > 65536 || len(sealed.Tag) != tagBytes {
		return nil, errors.New("ADE token ciphertext is invalid")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMADETokenCiphertextV1)
	if err != nil {
		return nil, fmt.Errorf("build ADE token AAD: %w", err)
	}
	gcm, err := mdmADECredentialGCM(dek)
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
		return nil, errors.New("ADE token authentication failed")
	}
	return plaintext, nil
}

func mdmADECredentialGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create ADE token cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create ADE token GCM: %w", err)
	}
	return gcm, nil
}
