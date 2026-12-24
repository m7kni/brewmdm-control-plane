package policy

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/google/uuid"
)

const signingRootAADPurpose = "brewmdm.policy-signing-root/v2"

var errSigningRootUnavailable = errors.New("policy signing root is unavailable")

type sealedSigningRoot struct {
	Epoch              uint64
	PublicKey          []byte
	Fingerprint        []byte
	WrappingKeyVersion uint32
	Nonce              []byte
	Ciphertext         []byte
	Tag                []byte
}

type signingRootMetadata struct {
	Epoch              uint64
	WrappingKeyVersion uint32
	PublicKeyBytes     int
	FingerprintBytes   int
	NonceBytes         int
	CiphertextBytes    int
	TagBytes           int
}

func (root sealedSigningRoot) metadata() signingRootMetadata {
	return signingRootMetadata{
		Epoch: root.Epoch, WrappingKeyVersion: root.WrappingKeyVersion,
		PublicKeyBytes: len(root.PublicKey), FingerprintBytes: len(root.Fingerprint),
		NonceBytes: len(root.Nonce), CiphertextBytes: len(root.Ciphertext), TagBytes: len(root.Tag),
	}
}

func generateSigningRoot(ctx context.Context, provider WrappingKeyProvider, instanceID uuid.UUID, epoch uint64) (sealedSigningRoot, error) {
	if ctx == nil || provider == nil || instanceID == uuid.Nil || epoch == 0 {
		return sealedSigningRoot{}, errSigningRootUnavailable
	}
	version, wrappingKey, err := provider.Active(ctx)
	if err != nil || version == 0 || len(wrappingKey) != sha256.Size {
		zeroBytes(wrappingKey)
		return sealedSigningRoot{}, errSigningRootUnavailable
	}
	defer zeroBytes(wrappingKey)

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return sealedSigningRoot{}, errSigningRootUnavailable
	}
	privateBytes, err := privateKey.Bytes()
	if err != nil || len(privateBytes) != ellipticScalarBytes() {
		zeroBytes(privateBytes)
		return sealedSigningRoot{}, errSigningRootUnavailable
	}
	defer zeroBytes(privateBytes)

	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return sealedSigningRoot{}, errSigningRootUnavailable
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return sealedSigningRoot{}, errSigningRootUnavailable
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return sealedSigningRoot{}, errSigningRootUnavailable
	}
	sealed := gcm.Seal(nil, nonce, privateBytes, signingRootAAD(instanceID, epoch, version))
	overhead := gcm.Overhead()
	if len(sealed) <= overhead {
		zeroBytes(sealed)
		return sealedSigningRoot{}, errSigningRootUnavailable
	}
	publicKey, err := privateKey.PublicKey.Bytes()
	if err != nil {
		return sealedSigningRoot{}, errSigningRootUnavailable
	}
	fingerprint := sha256.Sum256(publicKey)
	result := sealedSigningRoot{
		Epoch: epoch, PublicKey: publicKey, Fingerprint: append([]byte(nil), fingerprint[:]...), WrappingKeyVersion: version,
		Nonce: append([]byte(nil), nonce...), Ciphertext: append([]byte(nil), sealed[:len(sealed)-overhead]...), Tag: append([]byte(nil), sealed[len(sealed)-overhead:]...),
	}
	zeroBytes(sealed)
	return result, nil
}

func openSigningRoot(ctx context.Context, provider WrappingKeyProvider, instanceID uuid.UUID, root sealedSigningRoot) (*ecdsa.PrivateKey, error) {
	if ctx == nil || provider == nil || instanceID == uuid.Nil || !validSealedSigningRoot(root) {
		return nil, errSigningRootUnavailable
	}
	wrappingKey, err := provider.Lookup(ctx, root.WrappingKeyVersion)
	if err != nil || len(wrappingKey) != sha256.Size {
		zeroBytes(wrappingKey)
		return nil, errSigningRootUnavailable
	}
	defer zeroBytes(wrappingKey)
	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return nil, errSigningRootUnavailable
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(root.Nonce) != gcm.NonceSize() || len(root.Tag) != gcm.Overhead() {
		return nil, errSigningRootUnavailable
	}
	sealed := make([]byte, 0, len(root.Ciphertext)+len(root.Tag))
	sealed = append(sealed, root.Ciphertext...)
	sealed = append(sealed, root.Tag...)
	defer zeroBytes(sealed)
	plaintext, err := gcm.Open(nil, root.Nonce, sealed, signingRootAAD(instanceID, root.Epoch, root.WrappingKeyVersion))
	if err != nil || len(plaintext) != ellipticScalarBytes() {
		zeroBytes(plaintext)
		return nil, errSigningRootUnavailable
	}
	defer zeroBytes(plaintext)

	privateKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), plaintext)
	if err != nil {
		return nil, errSigningRootUnavailable
	}
	publicKey, err := privateKey.PublicKey.Bytes()
	if err != nil {
		return nil, errSigningRootUnavailable
	}
	fingerprint := sha256.Sum256(publicKey)
	if subtle.ConstantTimeCompare(publicKey, root.PublicKey) != 1 || subtle.ConstantTimeCompare(fingerprint[:], root.Fingerprint) != 1 {
		return nil, errSigningRootUnavailable
	}
	return privateKey, nil
}

func signPolicyBytes(privateKey *ecdsa.PrivateKey, signedBytes []byte) (string, error) {
	if privateKey == nil || len(signedBytes) == 0 {
		return "", errSigningRootUnavailable
	}
	digest := sha256.Sum256(signedBytes)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
	if err != nil {
		return "", errSigningRootUnavailable
	}
	halfOrder := new(big.Int).Rsh(new(big.Int).Set(privateKey.Curve.Params().N), 1)
	if s.Cmp(halfOrder) > 0 {
		s.Sub(privateKey.Curve.Params().N, s)
	}
	width := ellipticScalarBytes()
	signature := make([]byte, width*2)
	r.FillBytes(signature[:width])
	s.FillBytes(signature[width:])
	return base64.RawURLEncoding.EncodeToString(signature), nil
}

func validSealedSigningRoot(root sealedSigningRoot) bool {
	return root.Epoch > 0 && root.WrappingKeyVersion > 0 && len(root.PublicKey) == 1+2*ellipticScalarBytes() && root.PublicKey[0] == 4 && len(root.Fingerprint) == sha256.Size && len(root.Ciphertext) == ellipticScalarBytes() && len(root.Nonce) > 0 && len(root.Tag) > 0
}

func signingRootAAD(instanceID uuid.UUID, epoch uint64, version uint32) []byte {
	var buffer bytes.Buffer
	buffer.WriteString(signingRootAADPurpose)
	buffer.Write(instanceID[:])
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], epoch)
	buffer.Write(encoded[:])
	var wrapped [4]byte
	binary.BigEndian.PutUint32(wrapped[:], version)
	buffer.Write(wrapped[:])
	return buffer.Bytes()
}

func ellipticScalarBytes() int { return (elliptic.P256().Params().BitSize + 7) / 8 }

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
