package crypto

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// SealedMDMBetaProgramme is a beta token encrypted for one immutable material
// record. It uses the same AES-GCM envelope format as other instance secrets.
type SealedMDMBetaProgramme SealedFileVaultSecret

func (manager *InstanceDEKManager) betaProgrammeAAD(id string) ([]byte, error) {
	if manager == nil {
		return nil, ErrEnvelopeUnavailable
	}
	record, err := ParseRecordIdentity(id)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	return BuildAAD(manager.instance, record, InitialDEKGeneration, MDMBetaProgrammeCiphertextV1)
}

// SealMDMBetaProgrammeInTx uses the existing static instance envelope on the
// caller's transaction. It does not initialise or rewrap custody.
func (manager *InstanceDEKManager) SealMDMBetaProgrammeInTx(ctx context.Context, tx pgx.Tx, id string, token []byte) (SealedMDMBetaProgramme, error) {
	aad, err := manager.betaProgrammeAAD(id)
	if err != nil || manager.random == nil || len(token) == 0 {
		return SealedMDMBetaProgramme{}, ErrEnvelopeUnavailable
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return SealedMDMBetaProgramme{}, err
	}
	defer clear(dek)
	sealed, err := sealSecretUnderAAD(manager.random, dek, aad, token)
	return SealedMDMBetaProgramme(sealed), err
}

// OpenMDMBetaProgrammeInTx opens material only under its exact row ID. The
// caller must first check currentness and policy, and must clear the plaintext.
func (manager *InstanceDEKManager) OpenMDMBetaProgrammeInTx(ctx context.Context, tx pgx.Tx, id string, sealed SealedMDMBetaProgramme) ([]byte, error) {
	aad, err := manager.betaProgrammeAAD(id)
	if err != nil || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, ErrEnvelopeUnavailable
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openSecretUnderAAD(dek, aad, SealedFileVaultSecret(sealed))
}
