package crypto

import (
	"context"
	"crypto/rand"

	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// SealMDMADEToken authenticates one immutable token custody record. It does not
// establish current token usability, provenance, actor or transaction authority.
func (c *TxCipher) SealMDMADEToken(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, plaintext []byte) (SealedMDMADEToken, error) {
	return c.sealStaticADE(ctx, scope, recordID, MDMADETokenCiphertextV1, plaintext)
}

func (c *TxCipher) OpenMDMADEToken(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, sealed SealedMDMADEToken) ([]byte, error) {
	return c.openStaticADE(ctx, scope, recordID, MDMADETokenCiphertextV1, sealed)
}

func (c *TxCipher) SealADEOnboardingKey(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, plaintext []byte) (SealedADEOnboarding, error) {
	return c.sealStaticADE(ctx, scope, recordID, MDMADEOnboardingKeyCiphertextV1, plaintext)
}

func (c *TxCipher) OpenADEOnboardingKey(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, sealed SealedADEOnboarding) ([]byte, error) {
	return c.openStaticADE(ctx, scope, recordID, MDMADEOnboardingKeyCiphertextV1, sealed)
}

func (c *TxCipher) SealADEOnboardingState(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, plaintext []byte) (SealedADEOnboarding, error) {
	return c.sealStaticADE(ctx, scope, recordID, MDMADEOnboardingStateCiphertextV1, plaintext)
}

func (c *TxCipher) OpenADEOnboardingState(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, sealed SealedADEOnboarding) ([]byte, error) {
	return c.openStaticADE(ctx, scope, recordID, MDMADEOnboardingStateCiphertextV1, sealed)
}

func (c *TxCipher) SealADEOnboardingCandidate(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, plaintext []byte) (SealedADEOnboarding, error) {
	return c.sealStaticADE(ctx, scope, recordID, MDMADEOnboardingCandidateCiphertextV1, plaintext)
}

func (c *TxCipher) OpenADEOnboardingCandidate(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, sealed SealedADEOnboarding) ([]byte, error) {
	return c.openStaticADE(ctx, scope, recordID, MDMADEOnboardingCandidateCiphertextV1, sealed)
}

// Only the fixed exported methods above select purposes. The existing low-level
// codecs retain the payload/material bounds and unchanged generation/AAD format.
func (c *TxCipher) sealStaticADE(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, purpose AADPurpose, plaintext []byte) (SealedMDMADEToken, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil || (purpose != MDMADETokenCiphertextV1 && !onboardingPurpose(purpose)) {
		return SealedMDMADEToken{}, ErrEnvelopeUnavailable
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return SealedMDMADEToken{}, ErrEnvelopeUnavailable
	}
	defer clear(dek)
	var sealed SealedMDMADEToken
	if purpose == MDMADETokenCiphertextV1 {
		sealed, err = sealMDMADEToken(rand.Reader, dek, c.state.factory.instance, record, plaintext)
	} else {
		sealed, err = sealADEOnboarding(rand.Reader, dek, c.state.factory.instance, record, purpose, plaintext)
	}
	if err != nil || !c.valid(ctx, scope) {
		clear(sealed.Nonce)
		clear(sealed.Ciphertext)
		clear(sealed.Tag)
		return SealedMDMADEToken{}, ErrEnvelopeUnavailable
	}
	return sealed, nil
}

func (c *TxCipher) openStaticADE(ctx context.Context, scope *txentry.EnvelopeScope, recordID string, purpose AADPurpose, sealed SealedMDMADEToken) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil || (purpose != MDMADETokenCiphertextV1 && !onboardingPurpose(purpose)) {
		return nil, ErrEnvelopeUnavailable
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	defer clear(dek)
	var plaintext []byte
	if purpose == MDMADETokenCiphertextV1 {
		plaintext, err = openMDMADEToken(dek, c.state.factory.instance, record, sealed)
	} else {
		plaintext, err = openADEOnboarding(dek, c.state.factory.instance, record, purpose, sealed)
	}
	if err != nil || !c.valid(ctx, scope) {
		clear(plaintext)
		return nil, ErrEnvelopeUnavailable
	}
	return plaintext, nil
}
