package suppliedkey_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey/suppliedkeytest"
)

func TestSupported(t *testing.T) {
	t.Parallel()
	// Only the width and the exponent matter here. These are not usable keys.
	width := func(bits, exponent int) *rsa.PublicKey {
		return &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(1), bits-1, 1), E: exponent}
	}
	curve := func(curve elliptic.Curve) *ecdsa.PublicKey {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &key.PublicKey
	}
	edwards, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		key  any
		want bool
	}{
		{"RSA 2047", width(2047, 65537), false},
		{"RSA 2048", width(2048, 65537), true},
		{"RSA 3072", width(3072, 65537), true},
		{"RSA 4096", width(4096, 65537), true},
		{"RSA 4097", width(4097, 65537), false},
		{"exponent 1", width(2048, 1), false},
		{"exponent 3", width(2048, 3), true},
		{"even exponent", width(2048, 65536), false},
		{"exponent above 65537", width(2048, 65539), false},
		{"no modulus", &rsa.PublicKey{E: 65537}, false},
		{"P-224", curve(elliptic.P224()), false},
		{"P-256", curve(elliptic.P256()), true},
		{"P-384", curve(elliptic.P384()), true},
		{"P-521", curve(elliptic.P521()), true},
		{"Ed25519", edwards, false},
		{"none", nil, false},
	} {
		if got := suppliedkey.Supported(test.key); got != test.want {
			t.Errorf("%s: Supported() = %t, want %t", test.name, got, test.want)
		}
	}
}

func TestCheckSigned(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	message := func(extra *x509.Certificate, signers ...crypto.Signer) []byte {
		signed, err := pkcs7.NewSignedData([]byte("fixture"))
		if err != nil {
			t.Fatal(err)
		}
		for _, signer := range signers {
			if err := signed.AddSigner(certificate(t, signer), signer, pkcs7.SignerInfoConfig{}); err != nil {
				t.Fatal(err)
			}
		}
		if extra != nil {
			signed.AddCertificate(extra)
		}
		raw, err := signed.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, test := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"one RSA signer", message(nil, key), nil},
		{"one ECDSA signer with a chain certificate", message(certificate(t, key), other), nil},
		{"no signer", message(certificate(t, key)), suppliedkey.ErrSigners},
		{"two signers", message(nil, key, other), suppliedkey.ErrSigners},
		{"unused certificate with an unsupported key", message(certificate(t, edwards), key), suppliedkey.ErrKey},
		{"oversized signer", suppliedkeytest.SignedMessage(t, suppliedkeytest.WideBits), suppliedkey.ErrKey},
	} {
		if err := suppliedkey.CheckSigned(test.raw); !errors.Is(err, test.want) {
			t.Errorf("%s: CheckSigned() = %v, want %v", test.name, err, test.want)
		}
	}
	if err := suppliedkey.CheckSigned([]byte("not CMS")); err == nil {
		t.Error("CheckSigned() accepted a value that is not CMS")
	}
}

func certificate(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Fixture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
