package crypto

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cryptodb"
)

// ErrInstanceEnvelopeKey means the stored DEK cannot be opened by the supplied custody.
var ErrInstanceEnvelopeKey = errors.New("instance data envelope did not open")

// VerifyStoredInstanceEnvelope returns the wrapping-key version that opened the
// envelope without creating or rewrapping it. If no envelope exists, it returns
// zero and no error.
func VerifyStoredInstanceEnvelope(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, custody KeyCustody) (uint32, error) {
	row, err := cryptodb.New(tx).GetInstanceDEKEnvelope(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	stored, err := storedEnvelope(row.InstanceID, row.DekGeneration, row.EnvelopeRevision, row.WrappingKeyVersion, row.AadVersion, row.Nonce, row.Ciphertext, row.Tag)
	if err != nil || stored.InstanceID != instanceID.String() {
		return 0, ErrInstanceEnvelopeKey
	}
	instance, instanceErr := ParseInstanceIdentity(instanceID.String())
	record, recordErr := ParseRecordIdentity(instanceID.String())
	if instanceErr != nil || recordErr != nil {
		return 0, ErrInstanceEnvelopeKey
	}
	key, err := RequireWrappingKey(custody, stored.Envelope.WrappingKeyVersion)
	if err != nil {
		return 0, ErrInstanceEnvelopeKey
	}
	defer clear(key.Material)
	dek, err := OpenDEK(key.Material, instance, record, stored.Envelope)
	clear(dek)
	if err != nil {
		return 0, ErrInstanceEnvelopeKey
	}
	return key.Version, nil
}
