package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	KeyBytes = 32

	nonceBytes = 12
	tagBytes   = 16
)

// Envelope is ciphertext-only custody material. The plaintext DEK never
// belongs in persistence, logs, audit, or outbox payloads.
type Envelope struct {
	WrappingKeyVersion uint32
	AADVersion         uint16
	dekGeneration      DEKGeneration
	Nonce              []byte
	Ciphertext         []byte
	Tag                []byte
}

// DEKGeneration returns the generation authenticated into this envelope's
// AAD. It cannot be caller-mutated.
func (envelope Envelope) DEKGeneration() DEKGeneration { return envelope.dekGeneration }

// SealDEK encrypts exactly one DEK under a versioned deployment wrapping key.
// AAD is built by the closed Wave 0 purpose seam, so arbitrary strings cannot
// accidentally become a ciphertext domain.
func SealDEK(random io.Reader, wrappingKey []byte, instance InstanceIdentity, record RecordIdentity, dekGeneration DEKGeneration, wrappingKeyVersion uint32, plaintext []byte) (Envelope, error) {
	if random == nil || !validDEKGeneration(dekGeneration) || wrappingKeyVersion == 0 || len(wrappingKey) != KeyBytes || len(plaintext) != KeyBytes {
		return Envelope{}, errors.New("valid random source, key version, wrapping key, and DEK are required")
	}
	aad, err := BuildAAD(instance, record, dekGeneration, OrganizationDEKEnvelopeV1)
	if err != nil {
		return Envelope{}, fmt.Errorf("build envelope AAD: %w", err)
	}
	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return Envelope{}, fmt.Errorf("create envelope cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, fmt.Errorf("create envelope GCM: %w", err)
	}
	nonce := make([]byte, nonceBytes)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return Envelope{}, fmt.Errorf("generate envelope nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(sealed)
	if len(sealed) != KeyBytes+tagBytes {
		return Envelope{}, errors.New("unexpected envelope ciphertext size")
	}
	return Envelope{
		WrappingKeyVersion: wrappingKeyVersion,
		AADVersion:         1,
		dekGeneration:      dekGeneration,
		Nonce:              nonce,
		Ciphertext:         append([]byte(nil), sealed[:KeyBytes]...),
		Tag:                append([]byte(nil), sealed[KeyBytes:]...),
	}, nil
}

// OpenDEK verifies the complete envelope and returns a short-lived copy of the
// plaintext DEK to the caller. Callers own prompt disposal and must never
// persist or emit the returned bytes.
func OpenDEK(wrappingKey []byte, instance InstanceIdentity, record RecordIdentity, envelope Envelope) ([]byte, error) {
	if len(wrappingKey) != KeyBytes || envelope.WrappingKeyVersion == 0 || envelope.AADVersion != 1 || len(envelope.Nonce) != nonceBytes || len(envelope.Ciphertext) != KeyBytes || len(envelope.Tag) != tagBytes {
		return nil, errors.New("envelope material is invalid")
	}
	aad, err := BuildAAD(instance, record, envelope.dekGeneration, OrganizationDEKEnvelopeV1)
	if err != nil {
		return nil, fmt.Errorf("build envelope AAD: %w", err)
	}
	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return nil, fmt.Errorf("create envelope cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create envelope GCM: %w", err)
	}
	sealed := make([]byte, 0, len(envelope.Ciphertext)+len(envelope.Tag))
	defer clear(sealed)
	sealed = append(sealed, envelope.Ciphertext...)
	sealed = append(sealed, envelope.Tag...)
	plaintext, err := gcm.Open(nil, envelope.Nonce, sealed, aad)
	if err != nil || len(plaintext) != KeyBytes {
		return nil, errors.New("envelope authentication failed")
	}
	return plaintext, nil
}

// MDMDestructivePINDigest binds a destructive command PIN to one idempotency
// binding under a key derived from the instance DEK. A replay compares digests,
// so the stored request fingerprint never holds anything an offline guess of
// a short PIN could be tested against without the DEK. Distinct bindings give
// unlinkable digests for the same PIN.
func MDMDestructivePINDigest(dek, binding, pin []byte) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	if len(dek) != KeyBytes || len(binding) == 0 || len(pin) == 0 {
		return result, errors.New("valid DEK, binding and PIN are required")
	}
	derived := make([]byte, KeyBytes)
	defer clear(derived)
	if _, err := io.ReadFull(hkdf.New(sha256.New, dek, nil, []byte("brewmdm.mdm-destructive-pin-digest/v1")), derived); err != nil {
		return result, fmt.Errorf("derive destructive PIN digest key: %w", err)
	}
	mac := hmac.New(sha256.New, derived)
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(binding)))
	_, _ = mac.Write(length[:])
	_, _ = mac.Write(binding)
	_, _ = mac.Write(pin)
	copy(result[:], mac.Sum(nil))
	return result, nil
}

// EmailBlindIndex derives the closed per-DEK lookup key and authenticates the
// already-canonical email bytes. Canonicalization belongs to the future email
// ceremony; this primitive deliberately does not repair caller input.
func EmailBlindIndex(dek []byte, canonicalEmail []byte) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	if len(dek) != KeyBytes || len(canonicalEmail) == 0 {
		return result, errors.New("valid DEK and canonical email are required")
	}
	derived := make([]byte, KeyBytes)
	defer clear(derived)
	if _, err := io.ReadFull(hkdf.New(sha256.New, dek, nil, []byte("brewmdm.email-identity-blind-index/v1")), derived); err != nil {
		return result, fmt.Errorf("derive email blind-index key: %w", err)
	}
	mac := hmac.New(sha256.New, derived)
	_, _ = mac.Write(canonicalEmail)
	copy(result[:], mac.Sum(nil))
	return result, nil
}
