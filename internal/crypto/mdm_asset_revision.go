package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/google/uuid"
)

// AssetRevisionBinding names the immutable revision and its delivery metadata.
// The wrapping key must be dedicated to asset delivery, not an instance key.
type AssetRevisionBinding struct {
	RevisionID      uuid.UUID
	DeclarationID   uuid.UUID
	ContentType     string
	ReferenceSHA256 [sha256.Size]byte
	hosted          bool
}

// AssetRevisionKey is a versioned envelope for one asset revision's data key.
type AssetRevisionKey struct {
	Version                uint32
	Nonce, Ciphertext, Tag []byte
}

// SealedAssetRevision contains only the asset key envelope and sealed bytes.
type SealedAssetRevision struct {
	AssetRevisionKey
	Nonce, Ciphertext, Tag []byte
}

func assetRevisionAAD(instance InstanceIdentity, binding AssetRevisionBinding, version uint32) ([]byte, error) {
	record, err := ParseRecordIdentity(binding.RevisionID.String())
	if err != nil || !validIdentity(instance.bytes) || binding.DeclarationID == uuid.Nil || binding.ContentType == "" {
		return nil, ErrEnvelopeUnavailable
	}
	purpose := "brewmdm.mdm-asset-revision-content/v1"
	if version != 0 {
		purpose = "brewmdm.mdm-asset-revision-key/v1"
	}
	if binding.hosted {
		purpose = "brewmdm.mdm-hosted-asset-content/v1"
		if version != 0 {
			purpose = "brewmdm.mdm-hosted-asset-key/v1"
		}
	}
	result := buildAADFrames(instance, record, InitialDEKGeneration, purpose)
	result = append(result, binding.DeclarationID[:]...)
	result = binary.BigEndian.AppendUint32(result, version)
	result = append(result, binding.ReferenceSHA256[:]...)
	return append(result, binding.ContentType...), nil
}

// AssetRevisionSaveFingerprint binds one new receipt to its exact save using
// a key held outside PostgreSQL. The receipt is never a legacy replay lookup.
func AssetRevisionSaveFingerprint(custody KeyCustody, instance InstanceIdentity, binding AssetRevisionBinding, actor uuid.UUID, receipt [sha256.Size]byte, payload, content []byte) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	if custody == nil || actor == uuid.Nil || receipt == result {
		return result, ErrEnvelopeUnavailable
	}
	key, err := custody.CurrentWrappingKey()
	defer clear(key.Material)
	if err != nil || ValidateWrappingKey(key) != nil {
		return result, ErrEnvelopeUnavailable
	}
	aad, err := assetRevisionAAD(instance, binding, key.Version)
	if err != nil {
		return result, err
	}
	derive := hmac.New(sha256.New, key.Material)
	_, _ = derive.Write([]byte("brewmdm.mdm-asset-revision-save-receipt/v1"))
	macKey := derive.Sum(nil)
	defer clear(macKey)
	mac := hmac.New(sha256.New, macKey)
	_, _ = mac.Write(actor[:])
	_, _ = mac.Write(receipt[:])
	for _, part := range [][]byte{aad, payload, content} {
		_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		_, _ = mac.Write(part)
	}
	copy(result[:], mac.Sum(nil))
	return result, nil
}

// SealAssetRevision uses a fresh data key for each immutable asset revision.
func SealAssetRevision(random io.Reader, custody KeyCustody, instance InstanceIdentity, binding AssetRevisionBinding, content []byte) (SealedAssetRevision, error) {
	if random == nil || custody == nil || len(content) == 0 {
		return SealedAssetRevision{}, ErrEnvelopeUnavailable
	}
	aad, err := assetRevisionAAD(instance, binding, 0)
	if err != nil {
		return SealedAssetRevision{}, err
	}
	dek := make([]byte, KeyBytes)
	defer clear(dek)
	if _, err := io.ReadFull(random, dek); err != nil {
		return SealedAssetRevision{}, ErrEnvelopeUnavailable
	}
	key, err := wrapAssetRevisionKey(random, custody, instance, binding, dek, 0)
	if err != nil {
		return SealedAssetRevision{}, err
	}
	sealed, err := sealSecretUnderAAD(random, dek, aad, content)
	if err != nil {
		return SealedAssetRevision{}, err
	}
	return SealedAssetRevision{AssetRevisionKey: key, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag}, nil
}

// OpenAssetRevision authenticates metadata and bytes after delivery authorises the exact revision.
func OpenAssetRevision(custody KeyCustody, instance InstanceIdentity, binding AssetRevisionBinding, sealed SealedAssetRevision) ([]byte, error) {
	if len(sealed.Nonce) != nonceBytes || len(sealed.Tag) != tagBytes || len(sealed.Ciphertext) == 0 {
		return nil, ErrEnvelopeUnavailable
	}
	aad, err := assetRevisionAAD(instance, binding, 0)
	if err != nil {
		return nil, err
	}
	dek, err := openAssetRevisionKey(custody, instance, binding, sealed.AssetRevisionKey)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openSecretUnderAAD(dek, aad, SealedFileVaultSecret{Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag})
}

// RewrapAssetRevision changes the key envelope, not the immutable content ciphertext.
func RewrapAssetRevision(random io.Reader, custody KeyCustody, instance InstanceIdentity, binding AssetRevisionBinding, key AssetRevisionKey) (AssetRevisionKey, error) {
	if random == nil {
		return AssetRevisionKey{}, ErrEnvelopeUnavailable
	}
	dek, err := openAssetRevisionKey(custody, instance, binding, key)
	if err != nil {
		return AssetRevisionKey{}, err
	}
	defer clear(dek)
	return wrapAssetRevisionKey(random, custody, instance, binding, dek, key.Version)
}

func wrapAssetRevisionKey(random io.Reader, custody KeyCustody, instance InstanceIdentity, binding AssetRevisionBinding, dek []byte, minimumVersion uint32) (AssetRevisionKey, error) {
	wrapping, err := custody.CurrentWrappingKey()
	defer clear(wrapping.Material)
	if err != nil || ValidateWrappingKey(wrapping) != nil || wrapping.Version < minimumVersion {
		return AssetRevisionKey{}, ErrEnvelopeUnavailable
	}
	aad, err := assetRevisionAAD(instance, binding, wrapping.Version)
	if err != nil {
		return AssetRevisionKey{}, err
	}
	sealed, err := sealSecretUnderAAD(random, wrapping.Material, aad, dek)
	if err != nil {
		return AssetRevisionKey{}, err
	}
	return AssetRevisionKey{Version: wrapping.Version, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag}, nil
}

func openAssetRevisionKey(custody KeyCustody, instance InstanceIdentity, binding AssetRevisionBinding, key AssetRevisionKey) ([]byte, error) {
	if custody == nil || key.Version == 0 || len(key.Nonce) != nonceBytes || len(key.Ciphertext) != KeyBytes || len(key.Tag) != tagBytes {
		return nil, ErrEnvelopeUnavailable
	}
	wrapping, err := custody.WrappingKey(key.Version)
	defer clear(wrapping.Material)
	if err != nil || ValidateWrappingKey(wrapping) != nil || wrapping.Version != key.Version {
		return nil, ErrEnvelopeUnavailable
	}
	aad, err := assetRevisionAAD(instance, binding, key.Version)
	if err != nil {
		return nil, err
	}
	return openSecretUnderAAD(wrapping.Material, aad, SealedFileVaultSecret{Nonce: key.Nonce, Ciphertext: key.Ciphertext, Tag: key.Tag})
}
