// Package homebrewapi verifies signed Homebrew package metadata.
package homebrewapi

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// The trust anchor is the RSA public SubjectPublicKeyInfo shipped by Homebrew
// in Library/Homebrew/api/homebrew-1.pem.
//
//go:embed homebrew-1.spki.b64
var keySPKI string

var errUnverified = errors.New("could not verify Homebrew API signature")

// PinnedKey returns the upstream key shared by mirror import and lock authoring.
func PinnedKey() (*rsa.PublicKey, error) {
	der, err := base64.StdEncoding.Strict().DecodeString(keySPKI)
	if err != nil {
		return nil, errUnverified
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errUnverified
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errUnverified
	}
	return key, nil
}

// VerifyDocument checks the homebrew-1 RSASSA-PSS SHA-512 signature and returns
// the exact unencoded payload. Callers must validate the payload's shape.
func VerifyDocument(raw []byte, key *rsa.PublicKey) ([]byte, error) {
	var document struct {
		Payload    *string `json:"payload"`
		Signatures []struct {
			Protected string `json:"protected"`
			Header    struct {
				KeyID string `json:"kid"`
			} `json:"header"`
			Signature string `json:"signature"`
		} `json:"signatures"`
	}
	if json.Unmarshal(raw, &document) != nil || document.Payload == nil || key == nil {
		return nil, errUnverified
	}
	for _, signature := range document.Signatures {
		if signature.Header.KeyID != "homebrew-1" {
			continue
		}
		protected, err := decodeURLBase64(signature.Protected)
		if err != nil {
			return nil, errUnverified
		}
		var header struct {
			Algorithm string `json:"alg"`
			Encoded   *bool  `json:"b64"`
		}
		if json.Unmarshal(protected, &header) != nil || header.Algorithm != "PS512" || header.Encoded == nil || *header.Encoded {
			return nil, errUnverified
		}
		value, err := decodeURLBase64(signature.Signature)
		if err != nil {
			return nil, errUnverified
		}
		digest := sha512.Sum512([]byte(signature.Protected + "." + *document.Payload))
		if rsa.VerifyPSS(key, crypto.SHA512, digest[:], value, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA512}) != nil {
			return nil, errUnverified
		}
		return []byte(*document.Payload), nil
	}
	return nil, errUnverified
}

func decodeURLBase64(value string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(value, "="))
}
