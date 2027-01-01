package crypto

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cryptodb"
)

// SealOIDCDisplayInTx seals display-only bytes using the instance DEK from
// the caller's transaction. The caller must resolve the identity first.
func (f *TxCipherFactory) SealOIDCDisplayInTx(ctx context.Context, tx pgx.Tx, binding OIDCDisplayContext, plain []byte) (SealedOIDCDisplay, error) {
	if f == nil || len(plain) == 0 {
		return SealedOIDCDisplay{}, ErrEnvelopeUnavailable
	}
	aad, err := oidcDisplayAAD(f.instance, binding)
	if err != nil {
		return SealedOIDCDisplay{}, err
	}
	dek, err := f.readEnvelopeDEK(ctx, tx)
	if err != nil {
		return SealedOIDCDisplay{}, err
	}
	defer clear(dek)
	return sealOIDCDisplay(dek, aad, plain)
}

// OpenOIDCDisplayInTx opens display-only bytes selected by an authorised
// reader, using the same database transaction and exact identity context.
func (f *TxCipherFactory) OpenOIDCDisplayInTx(ctx context.Context, tx pgx.Tx, binding OIDCDisplayContext, sealed SealedOIDCDisplay) ([]byte, error) {
	if f == nil {
		return nil, ErrEnvelopeUnavailable
	}
	aad, err := oidcDisplayAAD(f.instance, binding)
	if err != nil {
		return nil, err
	}
	dek, err := f.readEnvelopeDEK(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openOIDCDisplay(dek, aad, sealed)
}

// BoundOIDCDisplay pairs display ciphertext with the exact identity selected by
// an authorised reader.
type BoundOIDCDisplay struct {
	Binding OIDCDisplayContext
	Sealed  SealedOIDCDisplay
}

// OpenOIDCDisplaysInTx opens one bounded page of display snapshots using the
// instance DEK from the caller's read transaction. A malformed entry produces
// a nil result at its position. The caller clears the returned plaintext.
func (f *TxCipherFactory) OpenOIDCDisplaysInTx(ctx context.Context, tx pgx.Tx, snapshots []BoundOIDCDisplay) ([][]byte, error) {
	if f == nil {
		return nil, ErrEnvelopeUnavailable
	}
	dek, err := f.readEnvelopeDEK(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	opened := make([][]byte, len(snapshots))
	for i, snapshot := range snapshots {
		if err := ctx.Err(); err != nil {
			for _, plain := range opened {
				clear(plain)
			}
			return nil, err
		}
		aad, err := oidcDisplayAAD(f.instance, snapshot.Binding)
		if err == nil {
			opened[i], _ = openOIDCDisplay(dek, aad, snapshot.Sealed)
		}
	}
	return opened, nil
}

// Rewrapping changes the wrapping key, not the DEK. A snapshot read is enough
// here and avoids taking a second connection or changing login lock order.
func (f *TxCipherFactory) readEnvelopeDEK(ctx context.Context, tx pgx.Tx) ([]byte, error) {
	if tx == nil || f.keys == nil {
		return nil, ErrEnvelopeUnavailable
	}
	row, err := cryptodb.New(tx).GetInstanceDEKEnvelope(ctx)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	stored, err := storedEnvelope(row.InstanceID, row.DekGeneration, row.EnvelopeRevision, row.WrappingKeyVersion, row.AadVersion, row.Nonce, row.Ciphertext, row.Tag)
	if err != nil || stored.InstanceID != f.instanceID {
		return nil, ErrEnvelopeUnavailable
	}
	key, err := f.keys.WrappingKey(stored.Envelope.WrappingKeyVersion)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	defer clear(key.Material)
	if key.Version != stored.Envelope.WrappingKeyVersion || ValidateWrappingKey(key) != nil {
		return nil, ErrEnvelopeUnavailable
	}
	return OpenDEK(key.Material, f.instance, f.record, stored.Envelope)
}
