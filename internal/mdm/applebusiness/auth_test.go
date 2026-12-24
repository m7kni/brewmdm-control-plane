package applebusiness

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
)

func TestSignAssertionSigningKeyPEM(t *testing.T) {
	const (
		privateKey   = "PRIVATE KEY"
		ecPrivateKey = "EC PRIVATE KEY"
	)
	generateEC := func(curve elliptic.Curve) *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal("generate synthetic EC key")
		}
		return key
	}
	pkcs8 := func(key any) []byte {
		t.Helper()
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal("encode synthetic PKCS#8 key")
		}
		return der
	}
	sec1 := func(key *ecdsa.PrivateKey) []byte {
		t.Helper()
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal("encode synthetic SEC1 key")
		}
		return der
	}
	encode := func(label string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der}))
	}
	key := generateEC(elliptic.P256())
	p256PKCS8 := pkcs8(key)
	p256SEC1 := sec1(key)
	standard := encode(privateKey, p256PKCS8)
	sign := func(keyPEM string) (string, error) {
		return signAssertion(CredentialMaterial{
			ClientID: "synthetic-client", KeyID: "synthetic-key", PrivateKeyPEM: keyPEM,
			ExpiresAt: fixtureTime.AddDate(0, 0, 1),
		}, fixtureTime)
	}

	for _, tc := range []struct{ name, keyPEM string }{
		{"PKCS8_PRIVATE_KEY", standard},
		{"PKCS8_EC_PRIVATE_KEY", encode(ecPrivateKey, p256PKCS8)},
		{"SEC1_EC_PRIVATE_KEY", encode(ecPrivateKey, p256SEC1)},
		{"surrounding_whitespace", " \n" + standard + "\t\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertion, err := sign(tc.keyPEM)
			if err != nil {
				if errors.Is(err, ErrCredentialInvalid) {
					t.Fatal("valid synthetic key was refused as an invalid credential")
				}
				t.Fatal("signing with a valid synthetic key failed")
			}
			parts := strings.Split(assertion, ".")
			if len(parts) != 3 {
				t.Fatal("expected a compact signed assertion")
			}
			digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil || len(sig) != 2*sha256.Size || !ecdsa.Verify(&key.PublicKey, digest[:],
				new(big.Int).SetBytes(sig[:sha256.Size]), new(big.Int).SetBytes(sig[sha256.Size:])) {
				t.Fatal("assertion signature did not verify with the original synthetic P-256 public key")
			}
		})
	}

	p384 := generateEC(elliptic.P384())
	p384PKCS8 := pkcs8(p384)
	p384SEC1 := sec1(p384)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate synthetic Ed25519 key")
	}
	edPKCS8 := pkcs8(edKey)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("generate synthetic RSA key")
	}
	rsaPKCS8 := pkcs8(rsaKey)
	withHeaders := string(pem.EncodeToMemory(&pem.Block{
		Type: ecPrivateKey, Headers: map[string]string{"Comment": "synthetic"}, Bytes: p256PKCS8,
	}))
	for _, tc := range []struct{ name, keyPEM string }{
		{"SEC1_PRIVATE_KEY", encode(privateKey, p256SEC1)},
		{"unrecognised_label", encode("SYNTHETIC KEY", p256PKCS8)},
		{"encrypted_label", encode("ENCRYPTED PRIVATE KEY", p256PKCS8)},
		{"P384_PKCS8_PRIVATE_KEY", encode(privateKey, p384PKCS8)},
		{"P384_PKCS8_EC_PRIVATE_KEY", encode(ecPrivateKey, p384PKCS8)},
		{"P384_SEC1_EC_PRIVATE_KEY", encode(ecPrivateKey, p384SEC1)},
		{"Ed25519_PRIVATE_KEY", encode(privateKey, edPKCS8)},
		{"Ed25519_EC_PRIVATE_KEY", encode(ecPrivateKey, edPKCS8)},
		{"RSA_PRIVATE_KEY", encode(privateKey, rsaPKCS8)},
		{"RSA_EC_PRIVATE_KEY", encode(ecPrivateKey, rsaPKCS8)},
		{"PKCS1_EC_PRIVATE_KEY", encode(ecPrivateKey, x509.MarshalPKCS1PrivateKey(rsaKey))},
		{"malformed_PKCS8", encode(ecPrivateKey, p256PKCS8[:len(p256PKCS8)-1])},
		{"malformed_SEC1", encode(ecPrivateKey, p256SEC1[:len(p256SEC1)-1])},
		{"malformed_PEM", standard[:strings.IndexByte(standard, '\n')+1] + "!" + standard[strings.IndexByte(standard, '\n')+2:]},
		{"headers", withHeaders},
		{"multiple_blocks", standard + encode(ecPrivateKey, p256PKCS8)},
		{"leading_text", "synthetic text\n" + standard},
		{"trailing_text", encode(ecPrivateKey, p256PKCS8) + "synthetic text"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertion, err := sign(tc.keyPEM)
			if assertion != "" || !errors.Is(err, ErrCredentialInvalid) || err.Error() != ErrCredentialInvalid.Error() {
				t.Fatal("expected no assertion and only ErrCredentialInvalid")
			}
		})
	}
}
