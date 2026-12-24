package crypto

import (
	"context"
	"crypto/rand"

	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// SealMDMEscrow uses the unchanged endpoint-secret domain. Resource scope
// possession grants no signer, actor, lifecycle, custody or delivery authority.
// Nonempty payloads preserve the existing codec's byte admission; inbound HTTP
// request limits are not stored RTS response limits. Record selection remains a
// caller responsibility: stable channel/kind or actual RTS plan, not enrolment UUID.
func (c *TxCipher) SealMDMEscrow(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, plaintext []byte) (SealedEndpointSecret, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil || len(plaintext) == 0 {
		return SealedEndpointSecret{}, ErrEnvelopeUnavailable
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return SealedEndpointSecret{}, ErrEnvelopeUnavailable
	}
	defer clear(dek)
	sealed, err := sealEndpointSecret(rand.Reader, dek, c.state.factory.instance, record, plaintext)
	if err != nil || !c.valid(ctx, scope) {
		clear(sealed.Nonce)
		clear(sealed.Ciphertext)
		clear(sealed.Tag)
		return SealedEndpointSecret{}, ErrEnvelopeUnavailable
	}
	return sealed, nil
}

func (c *TxCipher) OpenMDMEscrow(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, sealed SealedEndpointSecret) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil || len(sealed.Ciphertext) == 0 {
		return nil, ErrEnvelopeUnavailable
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	defer clear(dek)
	plaintext, err := openEndpointSecret(dek, c.state.factory.instance, record, sealed)
	if err != nil || !c.valid(ctx, scope) {
		clear(plaintext)
		return nil, ErrEnvelopeUnavailable
	}
	return plaintext, nil
}
