package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
)

// SealedMDMPushCredential is the authenticated ciphertext representation of
// one immutable private key or certificate custody record.
type SealedMDMPushCredential struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

func sealMDMPushCredential(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, plaintext []byte) (SealedMDMPushCredential, error) {
	if random == nil || len(dek) != KeyBytes || len(plaintext) == 0 {
		return SealedMDMPushCredential{}, errors.New("valid random source, DEK and push credential are required")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMPushCredentialCiphertextV1)
	if err != nil {
		return SealedMDMPushCredential{}, fmt.Errorf("build push credential AAD: %w", err)
	}
	gcm, err := mdmPushCredentialGCM(dek)
	if err != nil {
		return SealedMDMPushCredential{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return SealedMDMPushCredential{}, fmt.Errorf("generate push credential nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(sealed)
	if len(sealed) <= gcm.Overhead() {
		return SealedMDMPushCredential{}, errors.New("unexpected push credential ciphertext size")
	}
	boundary := len(sealed) - gcm.Overhead()
	return SealedMDMPushCredential{
		DEKGeneration: uint32(InitialDEKGeneration),
		AADVersion:    1,
		Nonce:         nonce,
		Ciphertext:    append([]byte(nil), sealed[:boundary]...),
		Tag:           append([]byte(nil), sealed[boundary:]...),
	}, nil
}

func openMDMPushCredential(dek []byte, instance InstanceIdentity, record RecordIdentity, sealed SealedMDMPushCredential) ([]byte, error) {
	if len(dek) != KeyBytes || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, errors.New("push credential ciphertext is invalid")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMPushCredentialCiphertextV1)
	if err != nil {
		return nil, fmt.Errorf("build push credential AAD: %w", err)
	}
	gcm, err := mdmPushCredentialGCM(dek)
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
		return nil, errors.New("push credential authentication failed")
	}
	return plaintext, nil
}

func mdmPushCredentialGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create push credential cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create push credential GCM: %w", err)
	}
	return gcm, nil
}
