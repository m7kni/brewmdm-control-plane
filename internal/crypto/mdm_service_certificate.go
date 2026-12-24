package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
)

// SealedMDMServiceCertificateChallenge is the authenticated ciphertext of one
// external SCEP CA challenge. The challenge is the only secret of a service
// certificate configuration; its record identity is the configuration's
// secret-store reference. Its AAD purpose is its own, so a sealed challenge
// never opens as any other record class and no other class opens as one.
type SealedMDMServiceCertificateChallenge struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

func sealMDMServiceCertificateChallenge(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, plaintext []byte) (SealedMDMServiceCertificateChallenge, error) {
	if random == nil || len(dek) != KeyBytes || len(plaintext) == 0 {
		return SealedMDMServiceCertificateChallenge{}, errors.New("valid random source, DEK and challenge are required")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMServiceCertificateChallengeCiphertextV1)
	if err != nil {
		return SealedMDMServiceCertificateChallenge{}, fmt.Errorf("build service certificate challenge AAD: %w", err)
	}
	gcm, err := mdmServiceCertificateChallengeGCM(dek)
	if err != nil {
		return SealedMDMServiceCertificateChallenge{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return SealedMDMServiceCertificateChallenge{}, fmt.Errorf("generate service certificate challenge nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(sealed)
	if len(sealed) <= gcm.Overhead() {
		return SealedMDMServiceCertificateChallenge{}, errors.New("unexpected service certificate challenge ciphertext size")
	}
	boundary := len(sealed) - gcm.Overhead()
	return SealedMDMServiceCertificateChallenge{
		DEKGeneration: uint32(InitialDEKGeneration),
		AADVersion:    1,
		Nonce:         nonce,
		Ciphertext:    append([]byte(nil), sealed[:boundary]...),
		Tag:           append([]byte(nil), sealed[boundary:]...),
	}, nil
}

// ErrMDMServiceCertificateChallengeRefused means the stored ciphertext itself
// is malformed or does not authenticate under its record and purpose: a
// permanent fault of that record. Any other open error (envelope, key or
// database) is transient and safe to retry.
var ErrMDMServiceCertificateChallengeRefused = errors.New("service certificate challenge ciphertext is refused")

func openMDMServiceCertificateChallenge(dek []byte, instance InstanceIdentity, record RecordIdentity, sealed SealedMDMServiceCertificateChallenge) ([]byte, error) {
	if len(dek) != KeyBytes || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, ErrMDMServiceCertificateChallengeRefused
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMServiceCertificateChallengeCiphertextV1)
	if err != nil {
		return nil, fmt.Errorf("build service certificate challenge AAD: %w", err)
	}
	gcm, err := mdmServiceCertificateChallengeGCM(dek)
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
		return nil, ErrMDMServiceCertificateChallengeRefused
	}
	return plaintext, nil
}

func mdmServiceCertificateChallengeGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create service certificate challenge cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create service certificate challenge GCM: %w", err)
	}
	return gcm, nil
}

// SealMDMServiceCertificateChallenge encrypts one challenge under its
// immutable record identity without exposing the instance DEK.
func (manager *InstanceDEKManager) SealMDMServiceCertificateChallenge(ctx context.Context, recordID string, plaintext []byte) (SealedMDMServiceCertificateChallenge, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return SealedMDMServiceCertificateChallenge{}, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return SealedMDMServiceCertificateChallenge{}, err
	}
	defer clear(dek)
	return sealMDMServiceCertificateChallenge(manager.random, dek, manager.instance, record, plaintext)
}

// OpenMDMServiceCertificateChallenge authenticates the instance, record and
// challenge purpose before returning a short-lived plaintext copy. Its only
// caller is the delivery-time InstallProfile materialiser.
func (manager *InstanceDEKManager) OpenMDMServiceCertificateChallenge(ctx context.Context, recordID string, sealed SealedMDMServiceCertificateChallenge) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, ErrMDMServiceCertificateChallengeRefused
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openMDMServiceCertificateChallenge(dek, manager.instance, record, sealed)
}
