package crypto

import (
	"context"
	"encoding/binary"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MDMProfileDispatchBinding identifies one actual send attempt, not an
// authored profile or a desired assignment.
type MDMProfileDispatchBinding struct {
	Queue, Command, Enrolment uuid.UUID
	Attempt                   int32
}

func profileDispatchAAD(instance InstanceIdentity, binding MDMProfileDispatchBinding) ([]byte, error) {
	queue, err := ParseRecordIdentity(binding.Queue.String())
	if err != nil || !validIdentity(binding.Command) || !validIdentity(binding.Enrolment) || binding.Attempt < 1 {
		return nil, ErrProtectedValueInvalid
	}
	aad, err := BuildAAD(instance, queue, InitialDEKGeneration, MDMProfileDispatchCiphertextV1)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	// Keep the existing AAD framing. Command and enrolment are fixed-width
	// UUIDs, and attempt is a positive SQL integer encoded in four bytes.
	aad = append(binary.BigEndian.AppendUint32(aad, 16), binding.Command[:]...)
	aad = append(binary.BigEndian.AppendUint32(aad, 16), binding.Enrolment[:]...)
	// #nosec G115 -- the attempt is a checked positive int32.
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(aad, 4), uint32(binding.Attempt)), nil
}

// SealMDMProfileDispatchInTx seals the inner InstallProfile payload using the
// existing instance DEK on the caller's transaction. It never creates or
// rewraps the DEK or takes another connection.
func (manager *InstanceDEKManager) SealMDMProfileDispatchInTx(ctx context.Context, tx pgx.Tx, binding MDMProfileDispatchBinding, payload []byte) (SealedFileVaultSecret, error) {
	if manager == nil || manager.random == nil || len(payload) == 0 {
		return SealedFileVaultSecret{}, ErrEnvelopeUnavailable
	}
	aad, err := profileDispatchAAD(manager.instance, binding)
	if err != nil {
		return SealedFileVaultSecret{}, err
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return SealedFileVaultSecret{}, err
	}
	defer clear(dek)
	return sealSecretUnderAAD(manager.random, dek, aad, payload)
}

// OpenMDMProfileDispatchInTx returns only an authenticated payload. The caller
// must establish access to this exact attempt first and clear the plaintext.
func (manager *InstanceDEKManager) OpenMDMProfileDispatchInTx(ctx context.Context, tx pgx.Tx, binding MDMProfileDispatchBinding, sealed SealedFileVaultSecret) ([]byte, error) {
	if manager == nil {
		return nil, ErrEnvelopeUnavailable
	}
	aad, err := profileDispatchAAD(manager.instance, binding)
	if err != nil {
		return nil, err
	}
	if sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, ErrProtectedValueInvalid
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	payload, err := openSecretUnderAAD(dek, aad, sealed)
	if err != nil {
		return nil, ErrProtectedValueInvalid
	}
	return payload, nil
}
