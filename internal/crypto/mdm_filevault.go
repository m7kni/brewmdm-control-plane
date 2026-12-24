package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// SealedFileVaultSecret is an instance-DEK ciphertext for one immutable record.
type SealedFileVaultSecret struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

func sealFileVault(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, purpose AADPurpose, plaintext []byte) (SealedFileVaultSecret, error) {
	if random == nil || len(dek) != KeyBytes || len(plaintext) == 0 || !fileVaultPurpose(purpose) {
		return SealedFileVaultSecret{}, ErrEnvelopeUnavailable
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, purpose)
	if err != nil {
		return SealedFileVaultSecret{}, ErrEnvelopeUnavailable
	}
	return sealSecretUnderAAD(random, dek, aad, plaintext)
}

// sealSecretUnderAAD seals under an AAD its caller has built in full.
func sealSecretUnderAAD(random io.Reader, dek, aad, plaintext []byte) (SealedFileVaultSecret, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return SealedFileVaultSecret{}, ErrEnvelopeUnavailable
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return SealedFileVaultSecret{}, ErrEnvelopeUnavailable
	}
	nonce := make([]byte, nonceBytes)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return SealedFileVaultSecret{}, ErrEnvelopeUnavailable
	}
	combined := gcm.Seal(nil, nonce, plaintext, aad)
	defer clear(combined)
	boundary := len(combined) - tagBytes
	return SealedFileVaultSecret{uint32(InitialDEKGeneration), 1, nonce, append([]byte(nil), combined[:boundary]...), append([]byte(nil), combined[boundary:]...)}, nil
}

func openFileVault(dek []byte, instance InstanceIdentity, record RecordIdentity, purpose AADPurpose, sealed SealedFileVaultSecret) ([]byte, error) {
	if len(dek) != KeyBytes || !fileVaultPurpose(purpose) || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, ErrEnvelopeUnavailable
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, purpose)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	return openSecretUnderAAD(dek, aad, sealed)
}

// openSecretUnderAAD opens under an AAD its caller has built in full. The
// caller has checked the sealed fields' shape.
func openSecretUnderAAD(dek, aad []byte, sealed SealedFileVaultSecret) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	combined := make([]byte, 0, len(sealed.Ciphertext)+tagBytes)
	combined = append(combined, sealed.Ciphertext...)
	combined = append(combined, sealed.Tag...)
	defer clear(combined)
	plain, err := gcm.Open(nil, sealed.Nonce, combined, aad)
	if err != nil || len(plain) == 0 {
		clear(plain)
		return nil, ErrEnvelopeUnavailable
	}
	return plain, nil
}

func fileVaultPurpose(p AADPurpose) bool {
	return p == MDMFileVaultEscrowKeyCiphertextV1 || p == MDMFileVaultPRKCiphertextV1 || p == MDMSealedCommandBodyCiphertextV1
}

type prkBinding struct {
	Version         int    `json:"v"`
	DeviceChannelID string `json:"deviceChannelId"`
	PRKGeneration   int64  `json:"prkGeneration"`
	PRK             string `json:"prk"`
}

func fileVaultPRKBinding(deviceID string, generation int64, prk []byte) ([]byte, error) {
	if deviceID == "" || generation <= 0 || len(prk) == 0 || !utf8.Valid(prk) {
		return nil, ErrEnvelopeUnavailable
	}
	return json.Marshal(prkBinding{1, deviceID, generation, string(prk)})
}
func parseFileVaultPRKBinding(deviceID string, generation int64, encoded []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var binding prkBinding
	if err := decoder.Decode(&binding); err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, ErrEnvelopeUnavailable
	}
	if binding.Version != 1 || binding.DeviceChannelID != deviceID || binding.PRKGeneration != generation || binding.PRK == "" {
		return nil, ErrEnvelopeUnavailable
	}
	canonical, err := json.Marshal(binding)
	defer clear(canonical)
	if err != nil || !bytes.Equal(encoded, canonical) {
		return nil, ErrEnvelopeUnavailable
	}
	return []byte(binding.PRK), nil
}
