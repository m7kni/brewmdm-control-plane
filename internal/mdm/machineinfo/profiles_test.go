package machineinfo

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"testing"
	"time"
)

type algorithmProfile struct {
	name              string
	key               crypto.Signer
	hash              crypto.Hash
	digest, signature asn1.ObjectIdentifier
	issued            x509.SignatureAlgorithm
}

func profiles(t *testing.T) []algorithmProfile {
	t.Helper()
	var all []algorithmProfile
	for _, bits := range []int{2048, 3072, 4096} {
		k := newKey(t, fmt.Sprintf("rsa%d", bits))
		for i, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
			all = append(all, algorithmProfile{fmt.Sprintf("RSA%d-SHA%d", bits, h.Size()*8), k, h, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, i + 1}, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11 + i}, []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA}[i]})
		}
	}
	for i, kind := range []string{"p256", "p384", "p521"} {
		all = append(all, algorithmProfile{kind, newKey(t, kind), []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}[i], asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, i + 1}, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2 + i}, []x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512}[i]})
	}
	return all
}
func TestEveryAdvertisedCMSAndIssuedChainProfile(t *testing.T) {
	all := profiles(t)
	leaves := profiles(t)
	rk := newKey(t, "p256")
	root := issue(t, rk, nil, nil, 1, true, x509.ECDSAWithSHA256)
	otherKey := newKey(t, "p256")
	otherRoot := issue(t, otherKey, nil, nil, 1000, true, x509.ECDSAWithSHA256)
	v := testVerifier(t, root, func() time.Time { return fixtureTime })
	wrong := testVerifier(t, otherRoot, func() time.Time { return fixtureTime })
	for i, issuer := range all {
		intermediate := issue(t, issuer.key, root, rk, int64(10+i), true, x509.ECDSAWithSHA256)
		for j, leafProfile := range leaves {
			t.Run(issuer.name+"/"+leafProfile.name, func(t *testing.T) {
				leaf := issue(t, leafProfile.key, intermediate, issuer.key, int64(100+j), false, issuer.issued)
				raw := makeCMS(t, fixtureXML, leaf, leafProfile.key, []*x509.Certificate{intermediate}, leafProfile.hash, leafProfile.digest, leafProfile.signature)
				c, e := v.Verify(context.Background(), raw)
				if e != nil {
					t.Fatalf("advertised profile: %v", e)
				}
				if e = v.Recheck(context.Background(), c); e != nil {
					t.Fatal(e)
				}
				damaged := append([]byte(nil), raw...)
				damaged[len(damaged)-1] ^= 1
				mustRefuse(t, v, damaged)
				mustRefuse(t, wrong, raw)
				expired := testVerifier(t, root, func() time.Time { return fixtureTime.Add(2 * time.Hour) })
				mustRefuse(t, expired, raw)
				// RSA supports both matching sha*WithRSA and rsaEncryption encodings.
				if _, ok := leafProfile.key.(*rsa.PrivateKey); ok {
					generic := makeCMS(t, fixtureXML, leaf, leafProfile.key, []*x509.Certificate{intermediate}, leafProfile.hash, leafProfile.digest, testOIDRSA)
					if _, e = v.Verify(context.Background(), generic); e != nil {
						t.Fatal(e)
					}
				}
			})
		}
	}
}
func mustRefuse(t *testing.T, v *Verifier, raw []byte) {
	t.Helper()
	c, e := v.Verify(context.Background(), raw)
	if e == nil {
		t.Fatal("public Verify accepted refusal vector")
	}
	if c.proof != nil || c.Serial() != "" {
		t.Fatal("refusal leaked claims")
	}
}

func TestIssuedWeakLinksAndUnsupportedKeys(t *testing.T) {
	rk := newKey(t, "rsa2048")
	// The exact pinned anchor may have a legacy SHA1 self-signature, never an issued link.
	root := issue(t, rk, nil, nil, 1, true, x509.SHA1WithRSA)
	v := testVerifier(t, root, func() time.Time { return fixtureTime })
	lk := newKey(t, "p256")
	leaf := issue(t, lk, root, rk, 2, false, x509.SHA256WithRSA)
	if _, e := v.Verify(context.Background(), makeCMS(t, fixtureXML, leaf, lk, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)); e != nil {
		t.Fatalf("legacy root self-signature incorrectly applied to chain: %v", e)
	}
	for _, sa := range []x509.SignatureAlgorithm{x509.SHA1WithRSA, x509.SHA256WithRSAPSS} {
		t.Run(sa.String(), func(t *testing.T) {
			bad := issue(t, lk, root, rk, 3, false, sa)
			mustRefuse(t, v, makeCMS(t, fixtureXML, bad, lk, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA))
		})
	}
	weak, e := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- Intentional weak signer: this negative fixture must prove rejection of 1024-bit RSA, not substitute an acceptable key.
	if e != nil {
		t.Fatal(e)
	}
	weakLeaf := issue(t, weak, root, rk, 4, false, x509.SHA256WithRSA)
	mustRefuse(t, v, makeCMS(t, fixtureXML, weakLeaf, weak, nil, crypto.SHA256, testOIDSHA256, testOIDRSA))
	weakCA := issue(t, weak, root, rk, 5, true, x509.SHA256WithRSA)
	weakIssued := issue(t, lk, weakCA, weak, 6, false, x509.SHA256WithRSA)
	mustRefuse(t, v, makeCMS(t, fixtureXML, weakIssued, lk, []*x509.Certificate{weakCA}, crypto.SHA256, testOIDSHA256, testOIDECDSA))
	p224, e := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	unsupported := issue(t, p224, root, rk, 7, false, x509.SHA256WithRSA)
	mustRefuse(t, v, makeCMS(t, fixtureXML, unsupported, p224, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA))
	// Strong curves with a mismatched issued signature hash are also outside v1.
	p384 := newKey(t, "p384")
	ca := issue(t, p384, root, rk, 8, true, x509.SHA256WithRSA)
	mismatch := issue(t, lk, ca, p384, 9, false, x509.ECDSAWithSHA256)
	mustRefuse(t, v, makeCMS(t, fixtureXML, mismatch, lk, []*x509.Certificate{ca}, crypto.SHA256, testOIDSHA256, testOIDECDSA))
}
