package crypto

import (
	"context"
	"crypto/sha256"
	"encoding/binary"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func appConfigurationAAD(instance InstanceIdentity, bundle string, revision int64) ([]byte, error) {
	if bundle == "" || revision < 1 {
		return nil, ErrProtectedValueInvalid
	}
	// The permanent record key is the bundle, not a database UUID. Use its
	// deterministic UUIDv8 in the record frame and bind the exact key as well.
	id := uuid.NewHash(sha256.New(), uuid.NameSpaceOID, []byte(bundle), 8)
	aad, err := BuildAAD(instance, RecordIdentity{bytes: id}, InitialDEKGeneration, MDMAppConfigurationCiphertextV1)
	if err != nil {
		return nil, err
	}
	// #nosec G115 -- revision is a positive SQL bigint.
	aad = binary.BigEndian.AppendUint64(aad, uint64(revision))
	return append(aad, bundle...), nil
}

// SealMDMAppConfigurationInTx seals one immutable dictionary under the existing instance DEK.
func (manager *InstanceDEKManager) SealMDMAppConfigurationInTx(ctx context.Context, tx pgx.Tx, bundle string, revision int64, plain []byte) (SealedFileVaultSecret, error) {
	if manager == nil || manager.random == nil || len(plain) == 0 {
		return SealedFileVaultSecret{}, ErrEnvelopeUnavailable
	}
	aad, err := appConfigurationAAD(manager.instance, bundle, revision)
	if err != nil {
		return SealedFileVaultSecret{}, err
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return SealedFileVaultSecret{}, err
	}
	defer clear(dek)
	return sealSecretUnderAAD(manager.random, dek, aad, plain)
}

// OpenMDMAppConfigurationInTx opens one immutable dictionary for delivery.
func (manager *InstanceDEKManager) OpenMDMAppConfigurationInTx(ctx context.Context, tx pgx.Tx, bundle string, revision int64, sealed SealedFileVaultSecret) ([]byte, error) {
	if manager == nil || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 ||
		len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, ErrEnvelopeUnavailable
	}
	aad, err := appConfigurationAAD(manager.instance, bundle, revision)
	if err != nil {
		return nil, err
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openSecretUnderAAD(dek, aad, sealed)
}
