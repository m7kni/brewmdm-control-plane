// Package suppliedkey decides whether a signed message, and the public key that
// arrived with it, may be read and used for verification. The cost of a verification grows with the
// key, and the sender picks the key before the server knows who the sender is,
// so the key is checked first. Reading a key costs next to
// nothing once the structure of the message is known to be ordinary.
package suppliedkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
)

var (
	// ErrKey means that a message carries a key of a kind or size no device uses.
	ErrKey = errors.New("supplied key is not supported")
	// ErrSigners means that a signed message does not have exactly one signer.
	ErrSigners = errors.New("signed message must have exactly one signer")
)

// Supported reports whether key is RSA within supplied-key-limits.v1.json with an
// odd public exponent, or ECDSA on P-256, P-384 or P-521.
func Supported(key any) bool {
	switch key := key.(type) {
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			return false
		}
		bits := key.N.BitLen()
		return bits >= limits.RSAMinBits && bits <= limits.RSAMaxBits && key.E >= limits.RSAMinExponent && key.E <= limits.RSAMaxExponent && key.E%2 == 1
	case *ecdsa.PublicKey:
		return key != nil && (key.Curve == elliptic.P256() || key.Curve == elliptic.P384() || key.Curve == elliptic.P521())
	}
	return false
}

// CheckSigned parses a CMS signed message and refuses it unless it has exactly
// one signer and every certificate in it holds a supported key. It verifies
// nothing: a caller does that next, with the same bytes.
func CheckSigned(raw []byte) error {
	signed, err := Parse(raw)
	if err != nil {
		return err
	}
	if len(signed.Signers) != 1 {
		return ErrSigners
	}
	for _, certificate := range signed.Certificates {
		if !Supported(certificate.PublicKey) {
			return ErrKey
		}
	}
	return nil
}
