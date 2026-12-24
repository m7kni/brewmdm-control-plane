package crypto

import (
	"io"

	"github.com/google/uuid"
)

// HostedAssetCipher seals files whose existing immutable locator is the declaration UUID.
// Its authenticated domain is separate from the revision and issuance model.
type HostedAssetCipher struct {
	instance InstanceIdentity
	keys     KeyCustody
}

// NewHostedAssetCipher binds asset-only custody to an installation identity.
func NewHostedAssetCipher(keys KeyCustody, instance InstanceIdentity) *HostedAssetCipher {
	if keys == nil || !validIdentity(instance.bytes) {
		return nil
	}
	return &HostedAssetCipher{instance: instance, keys: keys}
}

func hostedAssetBinding(id uuid.UUID, mediaType string) AssetRevisionBinding {
	return AssetRevisionBinding{RevisionID: id, DeclarationID: id, ContentType: mediaType, hosted: true}
}

// Seal returns the wrapping-key version and the packed authenticated envelope.
func (cipher *HostedAssetCipher) Seal(random io.Reader, id uuid.UUID, mediaType string, content []byte) (int32, []byte, error) {
	if cipher == nil {
		return 0, nil, ErrEnvelopeUnavailable
	}
	sealed, err := SealAssetRevision(random, cipher.keys, cipher.instance, hostedAssetBinding(id, mediaType), content)
	if err != nil {
		return 0, nil, ErrEnvelopeUnavailable
	}
	return packHostedAsset(sealed)
}

func packHostedAsset(sealed SealedAssetRevision) (int32, []byte, error) {
	if sealed.Version > 2147483647 {
		return 0, nil, ErrEnvelopeUnavailable
	}
	packed := make([]byte, 0, hostedAssetEnvelopeOverhead+len(sealed.Ciphertext))
	for _, part := range [][]byte{sealed.AssetRevisionKey.Nonce, sealed.AssetRevisionKey.Ciphertext, sealed.AssetRevisionKey.Tag, sealed.Nonce, sealed.Tag, sealed.Ciphertext} {
		packed = append(packed, part...)
	}
	return int32(sealed.Version), packed, nil
}

const hostedAssetEnvelopeOverhead = 2*nonceBytes + 2*tagBytes + KeyBytes

// Open authenticates the envelope against the declaration and media type. Call only after delivery authorisation.
func (cipher *HostedAssetCipher) Open(id uuid.UUID, mediaType string, version int32, packed []byte) ([]byte, error) {
	if cipher == nil {
		return nil, ErrEnvelopeUnavailable
	}
	content, err := unpackHostedAsset(version, packed)
	if err != nil {
		return nil, err
	}
	return OpenAssetRevision(cipher.keys, cipher.instance, hostedAssetBinding(id, mediaType), content)
}

// Rewrap changes custody of the hosted data key without opening or changing the file's ciphertext.
func (cipher *HostedAssetCipher) Rewrap(random io.Reader, id uuid.UUID, mediaType string, version int32, packed []byte) (int32, []byte, error) {
	if cipher == nil {
		return 0, nil, ErrEnvelopeUnavailable
	}
	content, err := unpackHostedAsset(version, packed)
	if err != nil {
		return 0, nil, err
	}
	content.AssetRevisionKey, err = RewrapAssetRevision(random, cipher.keys, cipher.instance, hostedAssetBinding(id, mediaType), content.AssetRevisionKey)
	if err != nil {
		return 0, nil, err
	}
	return packHostedAsset(content)
}

func unpackHostedAsset(version int32, packed []byte) (SealedAssetRevision, error) {
	if version <= 0 || len(packed) <= hostedAssetEnvelopeOverhead {
		return SealedAssetRevision{}, ErrEnvelopeUnavailable
	}
	take := func(n int) []byte {
		part := packed[:n]
		packed = packed[n:]
		return part
	}
	key := AssetRevisionKey{Version: uint32(version), Nonce: take(nonceBytes), Ciphertext: take(KeyBytes), Tag: take(tagBytes)}
	return SealedAssetRevision{AssetRevisionKey: key, Nonce: take(nonceBytes), Tag: take(tagBytes), Ciphertext: packed}, nil
}
