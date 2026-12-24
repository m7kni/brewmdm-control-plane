package machineinfo

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func resignCertificateAlgorithm(t *testing.T, leaf *x509.Certificate, signer crypto.Signer, algorithm []byte) *x509.Certificate {
	t.Helper()
	// X.509's algorithm enum ignores some parameter violations. Re-sign a real
	// certificate with the selected algorithm at both inner and outer sites.
	der := rewrite(t, leaf.Raw, []int{0, 2}, func([]byte) []byte { return algorithm })
	der = rewrite(t, der, []int{1}, func([]byte) []byte { return algorithm })
	var top asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &top); err != nil || len(rest) != 0 {
		t.Fatalf("invalid certificate fixture DER: %v", err)
	}
	var tbs asn1.RawValue
	if _, err := asn1.Unmarshal(top.Bytes, &tbs); err != nil {
		t.Fatalf("invalid TBS fixture DER: %v", err)
	}
	digest := sha256.Sum256(tbs.FullBytes)
	sig, e := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if e != nil {
		t.Fatal(e)
	}
	der = rewrite(t, der, []int{2}, func([]byte) []byte { return enc(t, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}) })
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal("fixture must reach enum-only verifier", e)
	}
	return cert
}
func TestIssuedAlgorithmParameters(t *testing.T) {
	v, leaf, key, root, rk := testSetup(t)
	malformed := resignCertificateAlgorithm(t, leaf, rk, sequence(t, enc(t, testOIDECDSA), []byte{5, 0}))
	if e := malformed.CheckSignatureFrom(root); e != nil {
		t.Fatal("fixture cryptography must be valid", e)
	}
	raw := makeCMS(t, fixtureXML, malformed, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	if _, e := v.Verify(context.Background(), raw); e == nil {
		t.Fatal("issued ECDSA NULL parameters accepted")
	}
	rsaKey := newKey(t, "rsa2048")
	rsaRoot := issue(t, rsaKey, nil, nil, 10, true, x509.SHA256WithRSA)
	rsaIssued := issue(t, key, rsaRoot, rsaKey, 11, false, x509.SHA256WithRSA)
	rsaVerifier := testVerifier(t, rsaRoot, v.now)
	rsaSigOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	for _, tc := range []struct {
		name   string
		params []byte
		accept bool
	}{{"absent", nil, true}, {"NULL", []byte{5, 0}, true}, {"integer", enc(t, 1), false}} {
		t.Run(tc.name, func(t *testing.T) {
			cert := resignCertificateAlgorithm(t, rsaIssued, rsaKey, sequence(t, enc(t, rsaSigOID), tc.params))
			if e := cert.CheckSignatureFrom(rsaRoot); e != nil {
				t.Fatal(e)
			}
			_, e := rsaVerifier.Verify(context.Background(), makeCMS(t, fixtureXML, cert, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA))
			if (e == nil) != tc.accept {
				t.Fatalf("accept=%v got %v", tc.accept, e)
			}
		})
	}
}
