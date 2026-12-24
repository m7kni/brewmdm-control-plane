// Package endpointsecret owns write-only endpoint credential persistence,
// targeting, authenticated delivery, and value-free receipts.
package endpointsecret

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

type EndpointSecretCustody interface {
	SealEndpointSecret(context.Context, string, []byte) (brewcrypto.SealedEndpointSecret, error)
	OpenEndpointSecret(context.Context, string, brewcrypto.SealedEndpointSecret) ([]byte, error)
}

type CustodyCipher struct{ custody EndpointSecretCustody }

func NewCustodyCipher(custody EndpointSecretCustody) (*CustodyCipher, error) {
	if custody == nil {
		return nil, errors.New("endpoint secret custody is required")
	}
	return &CustodyCipher{custody: custody}, nil
}

func (c *CustodyCipher) Seal(ctx context.Context, revisionID string, plaintext []byte) (SealedValue, error) {
	sealed, err := c.custody.SealEndpointSecret(ctx, revisionID, plaintext)
	if err != nil {
		return SealedValue{}, ErrUnavailable
	}
	return SealedValue{DEKGeneration: sealed.DEKGeneration, AADVersion: sealed.AADVersion, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag}, nil
}

func (c *CustodyCipher) Open(ctx context.Context, revisionID string, sealed SealedValue) ([]byte, error) {
	plaintext, err := c.custody.OpenEndpointSecret(ctx, revisionID, brewcrypto.SealedEndpointSecret{DEKGeneration: sealed.DEKGeneration, AADVersion: sealed.AADVersion, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag})
	if err != nil {
		clear(plaintext)
		return nil, ErrUnavailable
	}
	return plaintext, nil
}

// #nosec G101 -- this is a public domain-separation label, not credential material.
const endpointSecretAADPrefix = "brewmdm.endpoint-secret-ciphertext/v1\x00"

type SealedValue struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

// DEKProvider must provide the existing instance DEK only for the duration of
// the callback and clear its copy immediately afterwards.
type DEKProvider interface {
	WithDEK(context.Context, func([]byte) error) error
}

type AESGCMCipher struct {
	keys   DEKProvider
	random io.Reader
}

func NewAESGCMCipher(keys DEKProvider, random io.Reader) (*AESGCMCipher, error) {
	if keys == nil || random == nil {
		return nil, errors.New("endpoint secret cipher dependencies are required")
	}
	return &AESGCMCipher{keys: keys, random: random}, nil
}

func (c *AESGCMCipher) Seal(ctx context.Context, revisionID string, plaintext []byte) (SealedValue, error) {
	if c == nil || revisionID == "" || len(plaintext) == 0 {
		return SealedValue{}, ErrUnavailable
	}
	var result SealedValue
	err := c.keys.WithDEK(ctx, func(key []byte) error {
		gcm, err := endpointSecretGCM(key)
		if err != nil {
			return err
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := io.ReadFull(c.random, nonce); err != nil {
			return err
		}
		combined := gcm.Seal(nil, nonce, plaintext, []byte(endpointSecretAADPrefix+revisionID))
		defer clear(combined)
		boundary := len(combined) - gcm.Overhead()
		result = SealedValue{DEKGeneration: 1, AADVersion: 1, Nonce: nonce, Ciphertext: append([]byte(nil), combined[:boundary]...), Tag: append([]byte(nil), combined[boundary:]...)}
		return nil
	})
	if err != nil {
		return SealedValue{}, ErrUnavailable
	}
	return result, nil
}

func (c *AESGCMCipher) Open(ctx context.Context, revisionID string, sealed SealedValue) ([]byte, error) {
	if c == nil || revisionID == "" || sealed.DEKGeneration != 1 || sealed.AADVersion != 1 || len(sealed.Nonce) != 12 || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != 16 {
		return nil, ErrUnavailable
	}
	var plaintext []byte
	err := c.keys.WithDEK(ctx, func(key []byte) error {
		gcm, err := endpointSecretGCM(key)
		if err != nil {
			return err
		}
		combined := make([]byte, 0, len(sealed.Ciphertext)+len(sealed.Tag))
		defer clear(combined)
		combined = append(combined, sealed.Ciphertext...)
		combined = append(combined, sealed.Tag...)
		plaintext, err = gcm.Open(nil, sealed.Nonce, combined, []byte(endpointSecretAADPrefix+revisionID))
		return err
	})
	if err != nil || len(plaintext) == 0 {
		clear(plaintext)
		return nil, ErrUnavailable
	}
	return plaintext, nil
}

func endpointSecretGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("instance DEK is unavailable")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
