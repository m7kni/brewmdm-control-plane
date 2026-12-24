package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"
)

// SealedMDMEnrolmentIssuerConnection is the authenticated ciphertext of one
// external enrolment issuer's connection: its SCEP URL, CA identifier and
// static challenge together. Its record identity is the issuer id and its AAD
// purpose is its own, so it never opens as any other record class and no other
// class opens as one.
type SealedMDMEnrolmentIssuerConnection struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

// ErrMDMEnrolmentIssuerConnectionRefused means the stored ciphertext is
// malformed or does not authenticate under its record and purpose: a permanent
// fault of that record. Any other open error is transient.
var ErrMDMEnrolmentIssuerConnectionRefused = errors.New("enrolment issuer connection ciphertext is refused")

func sealMDMEnrolmentIssuerConnection(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, plaintext []byte) (SealedMDMEnrolmentIssuerConnection, error) {
	if random == nil || len(dek) != KeyBytes || len(plaintext) == 0 {
		return SealedMDMEnrolmentIssuerConnection{}, errors.New("valid random source, DEK and connection are required")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMEnrolmentIssuerConnectionCiphertextV1)
	if err != nil {
		return SealedMDMEnrolmentIssuerConnection{}, fmt.Errorf("build enrolment issuer connection AAD: %w", err)
	}
	gcm, err := mdmEnrolmentIssuerConnectionGCM(dek)
	if err != nil {
		return SealedMDMEnrolmentIssuerConnection{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return SealedMDMEnrolmentIssuerConnection{}, fmt.Errorf("generate enrolment issuer connection nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(sealed)
	if len(sealed) <= gcm.Overhead() {
		return SealedMDMEnrolmentIssuerConnection{}, errors.New("unexpected enrolment issuer connection ciphertext size")
	}
	boundary := len(sealed) - gcm.Overhead()
	return SealedMDMEnrolmentIssuerConnection{
		DEKGeneration: uint32(InitialDEKGeneration),
		AADVersion:    1,
		Nonce:         nonce,
		Ciphertext:    append([]byte(nil), sealed[:boundary]...),
		Tag:           append([]byte(nil), sealed[boundary:]...),
	}, nil
}

func openMDMEnrolmentIssuerConnection(dek []byte, instance InstanceIdentity, record RecordIdentity, sealed SealedMDMEnrolmentIssuerConnection) ([]byte, error) {
	if len(dek) != KeyBytes || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, ErrMDMEnrolmentIssuerConnectionRefused
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMEnrolmentIssuerConnectionCiphertextV1)
	if err != nil {
		return nil, fmt.Errorf("build enrolment issuer connection AAD: %w", err)
	}
	gcm, err := mdmEnrolmentIssuerConnectionGCM(dek)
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
		return nil, ErrMDMEnrolmentIssuerConnectionRefused
	}
	return plaintext, nil
}

func mdmEnrolmentIssuerConnectionGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create enrolment issuer connection cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create enrolment issuer connection GCM: %w", err)
	}
	return gcm, nil
}

// SealMDMEnrolmentIssuerConnection encrypts one issuer's connection under its
// immutable record identity without exposing the instance DEK.
func (manager *InstanceDEKManager) SealMDMEnrolmentIssuerConnection(ctx context.Context, recordID string, plaintext []byte) (SealedMDMEnrolmentIssuerConnection, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return SealedMDMEnrolmentIssuerConnection{}, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return SealedMDMEnrolmentIssuerConnection{}, err
	}
	defer clear(dek)
	return sealMDMEnrolmentIssuerConnection(manager.random, dek, manager.instance, record, plaintext)
}

// OpenMDMEnrolmentIssuerConnection authenticates the instance, record and
// purpose before returning a short-lived plaintext copy, for callers that hold
// no transaction.
func (manager *InstanceDEKManager) OpenMDMEnrolmentIssuerConnection(ctx context.Context, recordID string, sealed SealedMDMEnrolmentIssuerConnection) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, ErrMDMEnrolmentIssuerConnectionRefused
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openMDMEnrolmentIssuerConnection(dek, manager.instance, record, sealed)
}

// OpenMDMEnrolmentIssuerConnectionInTx is the same open on the caller's
// transaction only. The profile reservation renders the CA challenge while it
// holds a transaction, and a second connection could starve the pool.
func (manager *InstanceDEKManager) OpenMDMEnrolmentIssuerConnectionInTx(ctx context.Context, tx pgx.Tx, recordID string, sealed SealedMDMEnrolmentIssuerConnection) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, ErrMDMEnrolmentIssuerConnectionRefused
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openMDMEnrolmentIssuerConnection(dek, manager.instance, record, sealed)
}
