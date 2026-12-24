package oidc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
)

type attemptPurpose byte

const (
	attemptPurposeNonce attemptPurpose = iota + 1
	attemptPurposeCodeVerifier
)

type sealedAttemptSecret struct {
	Nonce      []byte
	Ciphertext []byte
	Tag        []byte
}

func generatePresentedSecret(random io.Reader, entropyBytes int) (string, error) {
	if random == nil || entropyBytes < 1 {
		return "", ErrUnavailable
	}
	value := make([]byte, entropyBytes)
	if _, err := io.ReadFull(random, value); err != nil {
		return "", ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func parsePresentedSecret(value string, entropyBytes int) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != entropyBytes || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrUnavailable
	}
	return decoded, nil
}

func generateCodeVerifier(random io.Reader, asciiBytes int) (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
	if random == nil || asciiBytes < 1 {
		return "", ErrUnavailable
	}
	result := make([]byte, asciiBytes)
	candidate := []byte{0}
	for position := range result {
		for {
			if _, err := io.ReadFull(random, candidate); err != nil {
				return "", ErrUnavailable
			}
			// Rejection sampling avoids modulo bias over the RFC 7636 alphabet.
			if int(candidate[0]) < (256/len(alphabet))*len(alphabet) {
				result[position] = alphabet[int(candidate[0])%len(alphabet)]
				break
			}
		}
	}
	return string(result), nil
}

func digestState(presented string) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte("brewmdm.oidc-state/v1\x00"))
	_, _ = digest.Write([]byte(presented))
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func digestBrowserCorrelation(presented string) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte("brewmdm.oidc-browser-correlation/v1\x00"))
	_, _ = digest.Write([]byte(presented))
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func sealAttemptSecret(random io.Reader, key, instanceID []byte, recordDigest [sha256.Size]byte, purpose attemptPurpose, plaintext []byte) (sealedAttemptSecret, error) {
	gcm, err := attemptGCM(key)
	if err != nil || len(instanceID) != 16 || !validAttemptPurpose(purpose) || len(plaintext) == 0 {
		return sealedAttemptSecret{}, ErrUnavailable
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return sealedAttemptSecret{}, ErrUnavailable
	}
	sealed := gcm.Seal(nil, nonce, plaintext, attemptAAD(instanceID, recordDigest, purpose))
	ciphertextLength := len(sealed) - gcm.Overhead()
	return sealedAttemptSecret{
		Nonce:      append([]byte(nil), nonce...),
		Ciphertext: append([]byte(nil), sealed[:ciphertextLength]...),
		Tag:        append([]byte(nil), sealed[ciphertextLength:]...),
	}, nil
}

func openAttemptSecret(key, instanceID []byte, recordDigest [sha256.Size]byte, purpose attemptPurpose, sealed sealedAttemptSecret) ([]byte, error) {
	gcm, err := attemptGCM(key)
	if err != nil || len(instanceID) != 16 || !validAttemptPurpose(purpose) || len(sealed.Nonce) != gcm.NonceSize() || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != gcm.Overhead() {
		return nil, ErrUnavailable
	}
	combined := make([]byte, 0, len(sealed.Ciphertext)+len(sealed.Tag))
	combined = append(combined, sealed.Ciphertext...)
	combined = append(combined, sealed.Tag...)
	plaintext, err := gcm.Open(nil, sealed.Nonce, combined, attemptAAD(instanceID, recordDigest, purpose))
	if err != nil || len(plaintext) == 0 {
		return nil, ErrUnavailable
	}
	return plaintext, nil
}

func attemptGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != sha256.Size {
		return nil, errors.New("OIDC attempt encryption key is invalid")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func attemptAAD(instanceID []byte, recordDigest [sha256.Size]byte, purpose attemptPurpose) []byte {
	result := make([]byte, 0, len("brewmdm.oidc-attempt/v1")+len(instanceID)+len(recordDigest)+1)
	result = append(result, "brewmdm.oidc-attempt/v1"...)
	result = append(result, instanceID...)
	result = append(result, recordDigest[:]...)
	result = append(result, byte(purpose))
	return result
}

func validAttemptPurpose(purpose attemptPurpose) bool {
	return subtle.ConstantTimeByteEq(byte(purpose), byte(attemptPurposeNonce))|
		subtle.ConstantTimeByteEq(byte(purpose), byte(attemptPurposeCodeVerifier)) == 1
}
