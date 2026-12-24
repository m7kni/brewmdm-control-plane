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

// SealedMDMServiceCAKey is the authenticated ciphertext of the built-in service
// CA's issuing private key (#2948). Its record identity is the issuing CA row.
// Its AAD purpose is its own, so the issuing key never opens as any other
// record class and no other class opens as it. The root key is never sealed
// here: it stays offline with the Owner.
type SealedMDMServiceCAKey struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

// ErrMDMServiceCAKeyRefused means the stored ciphertext is malformed or does not
// authenticate under its record and purpose: a permanent fault of that record.
var ErrMDMServiceCAKeyRefused = errors.New("service CA key ciphertext is refused")

func sealMDMServiceCAKey(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, plaintext []byte) (SealedMDMServiceCAKey, error) {
	if random == nil || len(dek) != KeyBytes || len(plaintext) == 0 {
		return SealedMDMServiceCAKey{}, errors.New("valid random source, DEK and key are required")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMServiceCAKeyCiphertextV1)
	if err != nil {
		return SealedMDMServiceCAKey{}, fmt.Errorf("build service CA key AAD: %w", err)
	}
	gcm, err := mdmServiceCAKeyGCM(dek)
	if err != nil {
		return SealedMDMServiceCAKey{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return SealedMDMServiceCAKey{}, fmt.Errorf("generate service CA key nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(sealed)
	if len(sealed) <= gcm.Overhead() {
		return SealedMDMServiceCAKey{}, errors.New("unexpected service CA key ciphertext size")
	}
	boundary := len(sealed) - gcm.Overhead()
	return SealedMDMServiceCAKey{
		DEKGeneration: uint32(InitialDEKGeneration),
		AADVersion:    1,
		Nonce:         nonce,
		Ciphertext:    append([]byte(nil), sealed[:boundary]...),
		Tag:           append([]byte(nil), sealed[boundary:]...),
	}, nil
}

func openMDMServiceCAKey(dek []byte, instance InstanceIdentity, record RecordIdentity, sealed SealedMDMServiceCAKey) ([]byte, error) {
	if len(dek) != KeyBytes || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, ErrMDMServiceCAKeyRefused
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMServiceCAKeyCiphertextV1)
	if err != nil {
		return nil, fmt.Errorf("build service CA key AAD: %w", err)
	}
	gcm, err := mdmServiceCAKeyGCM(dek)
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
		return nil, ErrMDMServiceCAKeyRefused
	}
	return plaintext, nil
}

func mdmServiceCAKeyGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create service CA key cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create service CA key GCM: %w", err)
	}
	return gcm, nil
}

// SealMDMServiceCAKey encrypts the issuing key under its immutable record
// identity without exposing the instance DEK.
func (manager *InstanceDEKManager) SealMDMServiceCAKey(ctx context.Context, recordID string, plaintext []byte) (SealedMDMServiceCAKey, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return SealedMDMServiceCAKey{}, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return SealedMDMServiceCAKey{}, err
	}
	defer clear(dek)
	return sealMDMServiceCAKey(manager.random, dek, manager.instance, record, plaintext)
}

// OpenMDMServiceCAKey authenticates the instance, record and purpose before
// returning a short-lived plaintext copy of the issuing key. The caller clears
// it once the signer is built.
func (manager *InstanceDEKManager) OpenMDMServiceCAKey(ctx context.Context, recordID string, sealed SealedMDMServiceCAKey) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, ErrMDMServiceCAKeyRefused
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openMDMServiceCAKey(dek, manager.instance, record, sealed)
}

// OpenMDMServiceCAKeyInTx reads the existing instance envelope on the
// issuer transaction's connection. The caller clears the returned key.
func (manager *InstanceDEKManager) OpenMDMServiceCAKeyInTx(ctx context.Context, tx pgx.Tx, recordID string, sealed SealedMDMServiceCAKey) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, ErrMDMServiceCAKeyRefused
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openMDMServiceCAKey(dek, manager.instance, record, sealed)
}
