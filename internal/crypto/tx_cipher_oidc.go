package crypto

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

// OIDCDisplayContext binds display-only bytes to an exact identity context.
// Issuer and Subject are not normalized. These supplied values are authenticated,
// not selected or verified against current rows, claims, or actor authority.
type OIDCDisplayContext struct {
	UserID, IdentityID, ConnectionID string
	Issuer, Subject                  string
}

// SealedOIDCDisplay uses the existing split nonce/ciphertext/tag convention.
// It grants no authentication, custody, read, or delivery authority. Its purpose
// and DEK generation are closed at v1, not caller-controlled metadata.
type SealedOIDCDisplay struct {
	Nonce, Ciphertext, Tag []byte
}

func oidcDisplayAAD(instance InstanceIdentity, binding OIDCDisplayContext) ([]byte, error) {
	identity, identityErr := ParseRecordIdentity(binding.IdentityID)
	user, userErr := ParseRecordIdentity(binding.UserID)
	connection, connectionErr := ParseRecordIdentity(binding.ConnectionID)
	if identityErr != nil || userErr != nil || connectionErr != nil ||
		binding.Issuer == "" || !utf8.ValidString(binding.Issuer) || uint64(len(binding.Issuer)) > wave4auth.OIDCV1IssuerUTF8Bytes ||
		binding.Subject == "" || !utf8.ValidString(binding.Subject) || uint64(len(binding.Subject)) > math.MaxUint32 {
		return nil, ErrEnvelopeUnavailable
	}
	aad, err := BuildAAD(instance, identity, InitialDEKGeneration, OIDCDisplayCiphertextV1)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	// Extend the established length-prefixed framing, with a fixed field order.
	// MaxUint32 above is encoding capacity, not an invented subject policy.
	for _, frame := range [][]byte{user.bytes[:], connection.bytes[:], []byte(binding.Issuer), []byte(binding.Subject)} {
		// #nosec G115 -- UUID widths and issuer/subject encoding capacity checked above.
		aad = binary.BigEndian.AppendUint32(aad, uint32(len(frame)))
		aad = append(aad, frame...)
	}
	return aad, nil
}

// SealOIDCDisplay seals opaque display snapshot bytes; it does not acquire or
// interpret claims or assert their eligibility. Only the supplied resource is used.
func (c *TxCipher) SealOIDCDisplay(ctx context.Context, scope *txentry.EnvelopeScope, binding OIDCDisplayContext, plain []byte) (SealedOIDCDisplay, error) {
	if !c.valid(ctx, scope) || len(plain) == 0 {
		return SealedOIDCDisplay{}, ErrEnvelopeUnavailable
	}
	aad, err := oidcDisplayAAD(c.state.factory.instance, binding)
	if err != nil {
		return SealedOIDCDisplay{}, err
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return SealedOIDCDisplay{}, err
	}
	defer clear(dek)
	sealed, err := sealOIDCDisplay(dek, aad, plain)
	if err != nil || !c.valid(ctx, scope) {
		return SealedOIDCDisplay{}, ErrEnvelopeUnavailable
	}
	return sealed, nil
}

func sealOIDCDisplay(dek, aad, plain []byte) (SealedOIDCDisplay, error) {
	gcm, err := emailIdentityGCM(dek)
	if err != nil {
		return SealedOIDCDisplay{}, ErrEnvelopeUnavailable
	}
	nonce := make([]byte, nonceBytes)
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return SealedOIDCDisplay{}, ErrEnvelopeUnavailable
	}
	sealed := gcm.Seal(nil, nonce, plain, aad)
	defer clear(sealed)
	boundary := len(sealed) - tagBytes
	return SealedOIDCDisplay{Nonce: nonce, Ciphertext: append([]byte(nil), sealed[:boundary]...), Tag: append([]byte(nil), sealed[boundary:]...)}, nil
}

func (c *TxCipher) OpenOIDCDisplay(ctx context.Context, scope *txentry.EnvelopeScope, binding OIDCDisplayContext, sealed SealedOIDCDisplay) ([]byte, error) {
	if !c.valid(ctx, scope) {
		return nil, ErrEnvelopeUnavailable
	}
	aad, err := oidcDisplayAAD(c.state.factory.instance, binding)
	if err != nil {
		return nil, err
	}
	dek, err := c.openDEK(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	plain, err := openOIDCDisplay(dek, aad, sealed)
	if err != nil || !c.valid(ctx, scope) {
		clear(plain)
		return nil, ErrEnvelopeUnavailable
	}
	return plain, nil
}

func openOIDCDisplay(dek, aad []byte, sealed SealedOIDCDisplay) ([]byte, error) {
	if len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, ErrEnvelopeUnavailable
	}
	gcm, err := emailIdentityGCM(dek)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	combined := make([]byte, 0, len(sealed.Ciphertext)+len(sealed.Tag))
	defer clear(combined)
	combined = append(combined, sealed.Ciphertext...)
	combined = append(combined, sealed.Tag...)
	plain, err := gcm.Open(nil, sealed.Nonce, combined, aad)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	return plain, nil
}
