package crypto

import (
	"context"
	"crypto/rand"

	"github.com/jackc/pgx/v5"
)

// EmailAssignmentIndexInTx derives the existing email blind index without a
// second pool acquisition. The caller decides whether an address is eligible.
func (f *TxCipherFactory) EmailAssignmentIndexInTx(ctx context.Context, tx pgx.Tx, canonical []byte) ([32]byte, error) {
	if f == nil || !boundedEmail(canonical) {
		return [32]byte{}, ErrEnvelopeUnavailable
	}
	dek, err := f.readEnvelopeDEK(ctx, tx)
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(dek)
	return EmailBlindIndex(dek, canonical)
}

// SealAssignmentEmailInTx protects the address for the pending user's UUID.
func (f *TxCipherFactory) SealAssignmentEmailInTx(ctx context.Context, tx pgx.Tx, userID string, canonical []byte) (SealedEmailIdentity, error) {
	record, err := ParseRecordIdentity(userID)
	if f == nil || err != nil || !boundedEmail(canonical) {
		return SealedEmailIdentity{}, ErrEnvelopeUnavailable
	}
	dek, err := f.readEnvelopeDEK(ctx, tx)
	if err != nil {
		return SealedEmailIdentity{}, err
	}
	defer clear(dek)
	return sealEmailIdentity(rand.Reader, dek, f.instance, record, canonical)
}

// OpenAssignmentEmailInTx is for the People projection, not sign-in. The
// caller must select the pending row in an authorised read transaction.
func (f *TxCipherFactory) OpenAssignmentEmailInTx(ctx context.Context, tx pgx.Tx, userID string, sealed SealedEmailIdentity) ([]byte, error) {
	record, err := ParseRecordIdentity(userID)
	if f == nil || err != nil || !boundedEmail(sealed.Ciphertext) || len(sealed.Nonce) != nonceBytes || len(sealed.Tag) != tagBytes {
		return nil, ErrEnvelopeUnavailable
	}
	dek, err := f.readEnvelopeDEK(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openEmailIdentity(dek, f.instance, record, sealed)
}
