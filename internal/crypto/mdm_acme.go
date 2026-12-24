package crypto

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// SealedMDMACMEOrderIdentifier is a ClientIdentifier encrypted for one immutable material
// record. It uses the same AES-GCM envelope format as other instance secrets.
type SealedMDMACMEOrderIdentifier SealedFileVaultSecret

func (manager *InstanceDEKManager) acmeIdentifierAAD(id string) ([]byte, error) {
	if manager == nil {
		return nil, ErrEnvelopeUnavailable
	}
	record, err := ParseRecordIdentity(id)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	return BuildAAD(manager.instance, record, InitialDEKGeneration, MDMACMEOrderIdentifierCiphertextV1)
}

// SealMDMACMEOrderIdentifierInTx uses the existing static instance envelope on the
// caller's transaction. It does not initialise or rewrap custody.
func (manager *InstanceDEKManager) SealMDMACMEOrderIdentifierInTx(ctx context.Context, tx pgx.Tx, id string, identifier []byte) (SealedMDMACMEOrderIdentifier, error) {
	aad, err := manager.acmeIdentifierAAD(id)
	if err != nil || manager.random == nil || len(identifier) == 0 {
		return SealedMDMACMEOrderIdentifier{}, ErrEnvelopeUnavailable
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return SealedMDMACMEOrderIdentifier{}, err
	}
	defer clear(dek)
	sealed, err := sealSecretUnderAAD(manager.random, dek, aad, identifier)
	return SealedMDMACMEOrderIdentifier(sealed), err
}

// OpenMDMACMEOrderIdentifierInTx opens material only under its exact row ID. The
// caller must first check currentness and policy, and must clear the plaintext.
func (manager *InstanceDEKManager) OpenMDMACMEOrderIdentifierInTx(ctx context.Context, tx pgx.Tx, id string, sealed SealedMDMACMEOrderIdentifier) ([]byte, error) {
	aad, err := manager.acmeIdentifierAAD(id)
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
