package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
)

// SealedMDMBaselineBinding is the authenticated ciphertext of one immutable
// tenant binding revision of the portable macOS baseline. Its AAD purpose is
// its own, so a sealed binding can never be opened as any other record class
// (an endpoint secret included) and no other class opens as a binding.
type SealedMDMBaselineBinding struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

func sealMDMBaselineBinding(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, plaintext []byte) (SealedMDMBaselineBinding, error) {
	if random == nil || len(dek) != KeyBytes || len(plaintext) == 0 {
		return SealedMDMBaselineBinding{}, errors.New("valid random source, DEK and baseline binding are required")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMBaselineBindingCiphertextV1)
	if err != nil {
		return SealedMDMBaselineBinding{}, fmt.Errorf("build baseline binding AAD: %w", err)
	}
	gcm, err := mdmBaselineBindingGCM(dek)
	if err != nil {
		return SealedMDMBaselineBinding{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return SealedMDMBaselineBinding{}, fmt.Errorf("generate baseline binding nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(sealed)
	if len(sealed) <= gcm.Overhead() {
		return SealedMDMBaselineBinding{}, errors.New("unexpected baseline binding ciphertext size")
	}
	boundary := len(sealed) - gcm.Overhead()
	return SealedMDMBaselineBinding{
		DEKGeneration: uint32(InitialDEKGeneration),
		AADVersion:    1,
		Nonce:         nonce,
		Ciphertext:    append([]byte(nil), sealed[:boundary]...),
		Tag:           append([]byte(nil), sealed[boundary:]...),
	}, nil
}

func openMDMBaselineBinding(dek []byte, instance InstanceIdentity, record RecordIdentity, sealed SealedMDMBaselineBinding) ([]byte, error) {
	if len(dek) != KeyBytes || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, errors.New("baseline binding ciphertext is invalid")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMBaselineBindingCiphertextV1)
	if err != nil {
		return nil, fmt.Errorf("build baseline binding AAD: %w", err)
	}
	gcm, err := mdmBaselineBindingGCM(dek)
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
		return nil, errors.New("baseline binding authentication failed")
	}
	return plaintext, nil
}

func mdmBaselineBindingGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create baseline binding cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create baseline binding GCM: %w", err)
	}
	return gcm, nil
}

// SealMDMBaselineBinding encrypts one binding revision for its immutable
// record identity without exposing the instance DEK outside this boundary.
func (manager *InstanceDEKManager) SealMDMBaselineBinding(ctx context.Context, recordID string, plaintext []byte) (SealedMDMBaselineBinding, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return SealedMDMBaselineBinding{}, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return SealedMDMBaselineBinding{}, err
	}
	defer clear(dek)
	return sealMDMBaselineBinding(manager.random, dek, manager.instance, record, plaintext)
}

// OpenMDMBaselineBinding authenticates the instance, record and baseline
// binding purpose before returning a short-lived plaintext copy.
func (manager *InstanceDEKManager) OpenMDMBaselineBinding(ctx context.Context, recordID string, sealed SealedMDMBaselineBinding) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openMDMBaselineBinding(dek, manager.instance, record, sealed)
}
