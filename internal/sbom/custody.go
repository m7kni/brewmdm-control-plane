// Package sbom contains the cryptographic primitives shared by SBOM export and
// offline verification. It deliberately has no dependency on policy custody.
package sbom

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const AttestationWrappingKeyNamespace = "brewmdm.sbom-attestation/1/"

var ErrAttestationUnavailable = errors.New("attestation unavailable")

// NewProductionAttestationWrappingKeyProvider constructs the provider used by
// the control-plane runtime. Its inputs are the separately provisioned SBOM
// custody domain and are deliberately not adapted from policy custody.
func NewProductionAttestationWrappingKeyProvider(sourceID, reference string, material []byte) (AttestationWrappingKeyProvider, error) {
	return NewStaticAttestationWrappingKeyProvider(sourceID, reference, map[string][]byte{reference: material})
}

// AttestationWrappingKeyProvider is intentionally separate from policy custody.
// Implementations must return newly allocated key material.
type AttestationWrappingKeyProvider interface {
	SourceID(ctx context.Context) (string, error)
	Active(ctx context.Context) (reference string, material []byte, err error)
	Lookup(ctx context.Context, reference string) ([]byte, error)
}

// SealedSigningKey is the persistence representation of one epoch's key.
type SealedSigningKey struct {
	Epoch                          uint64
	PublicKey, KeyFingerprint      []byte
	SourceID, WrappingKeyReference string
	Nonce, Ciphertext, Tag         []byte
}

func ValidateAttestationWrappingProvider(ctx context.Context, provider AttestationWrappingKeyProvider) error {
	if ctx == nil || provider == nil {
		return ErrAttestationUnavailable
	}
	source, err := provider.SourceID(ctx)
	if err != nil || !canonicalUUID(source) {
		return ErrAttestationUnavailable
	}
	ref, key, err := provider.Active(ctx)
	defer wipe(key)
	if err != nil || !validReference(ref) || len(key) != 32 {
		return ErrAttestationUnavailable
	}
	return nil
}

func GenerateSealedSigningKey(ctx context.Context, provider AttestationWrappingKeyProvider, instanceID, authorityID uuid.UUID, epoch uint64) (SealedSigningKey, error) {
	if instanceID == uuid.Nil || authorityID == uuid.Nil || epoch == 0 || ValidateAttestationWrappingProvider(ctx, provider) != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	source, err := provider.SourceID(ctx)
	if err != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	ref, wrapping, err := provider.Active(ctx)
	defer wipe(wrapping)
	if err != nil || !validReference(ref) || len(wrapping) != 32 {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	scalar, err := priv.Bytes()
	if err != nil || len(scalar) != 32 {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	defer wipe(scalar)
	block, err := aes.NewCipher(wrapping)
	if err != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	sealed := gcm.Seal(nil, nonce, scalar, AttestationAAD(instanceID, authorityID, epoch, source, ref))
	pub, err := priv.PublicKey.Bytes()
	if err != nil || len(pub) != 65 {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	fp := sha256.Sum256(pub)
	return SealedSigningKey{Epoch: epoch, PublicKey: pub, KeyFingerprint: fp[:], SourceID: source, WrappingKeyReference: ref, Nonce: nonce, Ciphertext: append([]byte(nil), sealed[:len(sealed)-gcm.Overhead()]...), Tag: append([]byte(nil), sealed[len(sealed)-gcm.Overhead():]...)}, nil
}

func OpenSealedSigningKey(ctx context.Context, provider AttestationWrappingKeyProvider, instanceID, authorityID uuid.UUID, sealed SealedSigningKey) (*ecdsa.PrivateKey, error) {
	if ctx == nil || provider == nil || instanceID == uuid.Nil || authorityID == uuid.Nil || sealed.Epoch == 0 || !canonicalUUID(sealed.SourceID) || !validReference(sealed.WrappingKeyReference) || len(sealed.PublicKey) != 65 || len(sealed.KeyFingerprint) != 32 || len(sealed.Nonce) != 12 || len(sealed.Ciphertext) != 32 || len(sealed.Tag) != 16 {
		return nil, ErrAttestationUnavailable
	}
	source, err := provider.SourceID(ctx)
	if err != nil || source != sealed.SourceID {
		return nil, ErrAttestationUnavailable
	}
	wrapping, err := provider.Lookup(ctx, sealed.WrappingKeyReference)
	defer wipe(wrapping)
	if err != nil || len(wrapping) != 32 {
		return nil, ErrAttestationUnavailable
	}
	block, err := aes.NewCipher(wrapping)
	if err != nil {
		return nil, ErrAttestationUnavailable
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrAttestationUnavailable
	}
	joined := append(append([]byte(nil), sealed.Ciphertext...), sealed.Tag...)
	plain, err := gcm.Open(nil, sealed.Nonce, joined, AttestationAAD(instanceID, authorityID, sealed.Epoch, sealed.SourceID, sealed.WrappingKeyReference))
	wipe(joined)
	if err != nil || len(plain) != 32 {
		wipe(plain)
		return nil, ErrAttestationUnavailable
	}
	defer wipe(plain)
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), plain)
	if err != nil {
		return nil, ErrAttestationUnavailable
	}
	pub, err := key.PublicKey.Bytes()
	if err != nil || len(pub) != 65 {
		return nil, ErrAttestationUnavailable
	}
	fp := sha256.Sum256(pub)
	if subtle.ConstantTimeCompare(pub, sealed.PublicKey) != 1 || subtle.ConstantTimeCompare(fp[:], sealed.KeyFingerprint) != 1 {
		return nil, ErrAttestationUnavailable
	}
	return key, nil
}

// RewrapSealedSigningKey moves one signing epoch to the provider's active
// wrapping reference without changing the signing key, epoch, public key, or
// fingerprint. Wrapping-key rotation and signing-key rotation are separate
// operations in the frozen trust contract.
func RewrapSealedSigningKey(ctx context.Context, provider AttestationWrappingKeyProvider, instanceID, authorityID uuid.UUID, sealed SealedSigningKey) (SealedSigningKey, error) {
	privateKey, err := OpenSealedSigningKey(ctx, provider, instanceID, authorityID, sealed)
	if err != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	source, err := provider.SourceID(ctx)
	if err != nil || source != sealed.SourceID {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	reference, wrapping, err := provider.Active(ctx)
	defer wipe(wrapping)
	if err != nil || !validReference(reference) || reference == sealed.WrappingKeyReference || len(wrapping) != sha256.Size {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	scalar, err := privateKey.Bytes()
	if err != nil || len(scalar) != 32 {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	defer wipe(scalar)
	block, err := aes.NewCipher(wrapping)
	if err != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return SealedSigningKey{}, ErrAttestationUnavailable
	}
	ciphertextAndTag := gcm.Seal(nil, nonce, scalar, AttestationAAD(instanceID, authorityID, sealed.Epoch, source, reference))
	defer wipe(ciphertextAndTag)
	overhead := gcm.Overhead()
	return SealedSigningKey{
		Epoch: sealed.Epoch, PublicKey: append([]byte(nil), sealed.PublicKey...), KeyFingerprint: append([]byte(nil), sealed.KeyFingerprint...),
		SourceID: source, WrappingKeyReference: reference, Nonce: append([]byte(nil), nonce...),
		Ciphertext: append([]byte(nil), ciphertextAndTag[:len(ciphertextAndTag)-overhead]...), Tag: append([]byte(nil), ciphertextAndTag[len(ciphertextAndTag)-overhead:]...),
	}, nil
}

func AttestationAAD(instanceID, authorityID uuid.UUID, epoch uint64, sourceID, reference string) []byte {
	return FrameLP32([]byte("brewmdm.sbom-attestation-root/v1"), instanceID[:], authorityID[:], uint64Bytes(epoch), []byte(sourceID), []byte(reference))
}
func validReference(v string) bool {
	return strings.HasPrefix(v, AttestationWrappingKeyNamespace) && len(v) <= 255 && len(v) > len(AttestationWrappingKeyNamespace) && utf8.ValidString(v)
}
func canonicalUUID(v string) bool { return canonicalid.Valid(v) }
func wipe(v []byte) {
	for i := range v {
		v[i] = 0
	}
}
