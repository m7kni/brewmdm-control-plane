package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
)

// SealedEmailIdentity maps exactly to the nonce/ciphertext/tag columns on
// user_email_identities. Its AAD and DEK generation are closed at v1 by the
// schema and package vocabulary rather than caller-controlled metadata.
type SealedEmailIdentity struct {
	Nonce      []byte
	Ciphertext []byte
	Tag        []byte
}

func sealEmailIdentity(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, plaintext []byte) (SealedEmailIdentity, error) {
	if random == nil || len(dek) != KeyBytes || len(plaintext) == 0 {
		return SealedEmailIdentity{}, errors.New("valid random source, DEK, and email identity are required")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, EmailIdentityCiphertextV1)
	if err != nil {
		return SealedEmailIdentity{}, fmt.Errorf("build email identity AAD: %w", err)
	}
	gcm, err := emailIdentityGCM(dek)
	if err != nil {
		return SealedEmailIdentity{}, err
	}
	nonce := make([]byte, nonceBytes)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return SealedEmailIdentity{}, fmt.Errorf("generate email identity nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(sealed)
	if len(sealed) <= tagBytes {
		return SealedEmailIdentity{}, errors.New("unexpected email identity ciphertext size")
	}
	boundary := len(sealed) - tagBytes
	return SealedEmailIdentity{
		Nonce:      nonce,
		Ciphertext: append([]byte(nil), sealed[:boundary]...),
		Tag:        append([]byte(nil), sealed[boundary:]...),
	}, nil
}

func openEmailIdentity(dek []byte, instance InstanceIdentity, record RecordIdentity, sealed SealedEmailIdentity) ([]byte, error) {
	if len(dek) != KeyBytes || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, errors.New("email identity ciphertext is invalid")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, EmailIdentityCiphertextV1)
	if err != nil {
		return nil, fmt.Errorf("build email identity AAD: %w", err)
	}
	gcm, err := emailIdentityGCM(dek)
	if err != nil {
		return nil, err
	}
	combined := make([]byte, 0, len(sealed.Ciphertext)+len(sealed.Tag))
	defer clear(combined)
	combined = append(combined, sealed.Ciphertext...)
	combined = append(combined, sealed.Tag...)
	plaintext, err := gcm.Open(nil, sealed.Nonce, combined, aad)
	if err != nil || len(plaintext) == 0 {
		return nil, errors.New("email identity authentication failed")
	}
	return plaintext, nil
}

func emailIdentityGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create email identity cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create email identity GCM: %w", err)
	}
	return gcm, nil
}
