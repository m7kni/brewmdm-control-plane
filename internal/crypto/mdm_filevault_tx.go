package crypto

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cryptodb"
)

// OpenMDMFileVaultPRKInTx opens one sealed recovery key on the caller's
// transaction only: a plain envelope read through tx, the already composed
// static wrapping key for the envelope's exact version, and the FileVault
// AAD and payload binding checks. It never takes a second connection, never
// initialises or rewraps the envelope, takes no share lock and never calls a
// remote key resolver. A missing, mismatched, non-static or corrupt envelope
// and a sealed value that does not authenticate return ErrEnvelopeUnavailable;
// any other error is a dependency fault on tx. Temporary DEK and binding
// buffers are cleared on every exit.
func (manager *InstanceDEKManager) OpenMDMFileVaultPRKInTx(ctx context.Context, tx pgx.Tx, recordID, deviceID string, generation int64, sealed SealedFileVaultSecret) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	binding, err := openFileVault(dek, manager.instance, record, MDMFileVaultPRKCiphertextV1, sealed)
	clear(dek)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	defer clear(binding)
	prk, err := parseFileVaultPRKBinding(deviceID, generation, binding)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	return prk, nil
}

// openDEKInTx opens the instance DEK on the caller's transaction only, as
// OpenMDMFileVaultPRKInTx describes. The caller clears the returned key.
func (manager *InstanceDEKManager) openDEKInTx(ctx context.Context, tx pgx.Tx) ([]byte, error) {
	if manager == nil || tx == nil {
		return nil, ErrEnvelopeUnavailable
	}
	static, ok := manager.custody.(*StaticKeyCustody)
	if !ok || static == nil {
		return nil, ErrEnvelopeUnavailable
	}
	row, err := cryptodb.New(tx).GetInstanceDEKEnvelope(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrEnvelopeUnavailable
	}
	if err != nil {
		return nil, fmt.Errorf("read DEK envelope in caller transaction: %w", err)
	}
	stored, err := storedEnvelope(row.InstanceID, row.DekGeneration, row.EnvelopeRevision, row.WrappingKeyVersion, row.AadVersion, row.Nonce, row.Ciphertext, row.Tag)
	if err != nil || stored.InstanceID != manager.instanceID {
		return nil, ErrEnvelopeUnavailable
	}
	key, err := RequireWrappingKey(static, stored.Envelope.WrappingKeyVersion)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	dek, err := OpenDEK(key.Material, manager.instance, manager.record, stored.Envelope)
	clear(key.Material)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	return dek, nil
}
