package sbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"
)

// VerifyOfflineSignature verifies the cryptographic offline portion of an
// artifact after strict bundle and document parsing has supplied its fields.
func VerifyOfflineSignature(metadata VerifierMetadata, fields SignedFields, keyFingerprint, signature string) error {
	if err := metadata.Validate(); err != nil {
		return err
	}
	if metadata.InstanceID != fields.InstanceID.String() || metadata.AuthorityID != fields.AuthorityID.String() || metadata.GeneratedAt.Before(fields.GeneratedAt) {
		return errors.New("attestation metadata mismatch")
	}
	var selected *EpochMetadata
	for i := range metadata.Epochs {
		if metadata.Epochs[i].Epoch == fields.SigningEpoch {
			selected = &metadata.Epochs[i]
			break
		}
	}
	if selected == nil || selected.KeyFingerprint != keyFingerprint || !epochActiveAt(*selected, fields.GeneratedAt) {
		return errors.New("attestation metadata mismatch")
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(selected.PublicKey)
	if err != nil {
		return errors.New("attestation metadata mismatch")
	}
	fingerprint := sha256.Sum256(publicKey)
	if !bytes.Equal(fingerprint[:], mustHex(keyFingerprint)) {
		return errors.New("attestation metadata mismatch")
	}
	signatureBytes, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return errors.New("invalid attestation signature")
	}
	preimage, err := fields.Bytes()
	if err != nil {
		return err
	}
	return VerifyP1363(publicKey, preimage, signatureBytes)
}

func verifyMetadataHistory(bundled, trusted VerifierMetadata, fields SignedFields, keyFingerprint string) error {
	if err := bundled.Validate(); err != nil {
		return err
	}
	if err := trusted.Validate(); err != nil {
		return err
	}
	if bundled.InstanceID != fields.InstanceID.String() || bundled.AuthorityID != fields.AuthorityID.String() ||
		bundled.GeneratedAt != fields.GeneratedAt || trusted.InstanceID != bundled.InstanceID || trusted.AuthorityID != bundled.AuthorityID ||
		trusted.GeneratedAt.Before(bundled.GeneratedAt) {
		return errors.New("attestation metadata mismatch")
	}
	bundledEpoch := metadataEpoch(bundled, fields.SigningEpoch)
	trustedEpoch := metadataEpoch(trusted, fields.SigningEpoch)
	if bundledEpoch == nil || trustedEpoch == nil || bundledEpoch.KeyFingerprint != keyFingerprint || trustedEpoch.KeyFingerprint != keyFingerprint ||
		bundledEpoch.PublicKey != trustedEpoch.PublicKey || !epochActiveAt(*bundledEpoch, fields.GeneratedAt) || !epochActiveAt(*trustedEpoch, fields.GeneratedAt) {
		return errors.New("attestation metadata mismatch")
	}
	return nil
}

func metadataEpoch(metadata VerifierMetadata, epoch uint64) *EpochMetadata {
	for index := range metadata.Epochs {
		if metadata.Epochs[index].Epoch == epoch {
			return &metadata.Epochs[index]
		}
	}
	return nil
}
func epochActiveAt(epoch EpochMetadata, generatedAt time.Time) bool {
	return !generatedAt.Before(epoch.ActivatedAt) && (epoch.RetiredAt == nil || generatedAt.Before(*epoch.RetiredAt))
}
func mustHex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return nil
	}
	return decoded
}
