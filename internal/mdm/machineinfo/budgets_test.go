package machineinfo

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"
	"time"
)

func derSize(t *testing.T, raw []byte) (int, int) {
	t.Helper()
	var v asn1.RawValue
	rest, e := asn1.Unmarshal(raw, &v)
	if e != nil || len(rest) != 0 {
		t.Fatal("invalid test DER")
	}
	count, depth := 1, 1
	if v.IsCompound {
		data := v.Bytes
		for len(data) > 0 {
			var child asn1.RawValue
			next, e := asn1.Unmarshal(data, &child)
			if e != nil {
				t.Fatal(e)
			}
			c, d := derSize(t, child.FullBytes)
			count += c
			if d+1 > depth {
				depth = d + 1
			}
			data = next
		}
	}
	return count, depth
}
func TestCMSAndDERExactAndOneOverBudgets(t *testing.T) {
	v, leaf, key, _, _ := testSetup(t)
	makeExtra := func(value []byte) []byte {
		return makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, attr(t, asn1.ObjectIdentifier{1, 2, 3, 4}, value))
	}
	check := func(t *testing.T, raw []byte, accept bool) {
		t.Helper()
		_, e := v.Verify(context.Background(), raw)
		if (e == nil) != accept {
			t.Fatalf("accept=%v got %v", accept, e)
		}
	}
	t.Run("bodyBytes-and-cmsBytes", func(t *testing.T) {
		// RSA has a fixed signature width so adjusting attribute padding cannot
		// change the target length. Every byte is authenticated by public Verify.
		_, _, _, root, rk := testSetup(t)
		rsaKey := newKey(t, "rsa2048")
		rsaLeaf := issue(t, rsaKey, root, rk, 6, false, x509.ECDSAWithSHA256)
		own := testVerifier(t, root, func() time.Time { return fixtureTime })
		for _, over := range []int{0, 1} {
			padding := 1048576 - 1024
			var raw []byte
			for tries := 0; tries < 5; tries++ {
				raw = makeCMS(t, fixtureXML, rsaLeaf, rsaKey, nil, crypto.SHA256, testOIDSHA256, testOIDRSA, attr(t, asn1.ObjectIdentifier{1, 2, 3, 4}, enc(t, make([]byte, padding))))
				if len(raw) == 1048576+over {
					break
				}
				padding += 1048576 + over - len(raw)
			}
			if len(raw) != 1048576+over {
				t.Fatal("test target not reached")
			}
			_, e := own.Verify(context.Background(), raw)
			if (e == nil) != (over == 0) {
				t.Fatalf("body/CMS boundary: %v", e)
			}
			if over == 1 {
				// These equal production bounds need independent protection.
				// Relax only the peer bound in private counterfactual fixtures.
				for _, active := range []string{"bodyBytes", "cmsBytes"} {
					isolated := testVerifier(t, root, own.now)
					if active == "bodyBytes" {
						isolated.limits.CMSBytes++
					} else {
						isolated.limits.BodyBytes++
					}
					if _, e := isolated.Verify(context.Background(), raw); !errors.Is(e, ErrUnsupported) {
						t.Fatalf("independent %s guard: %v", active, e)
					}
				}
				relaxed := testVerifier(t, root, own.now)
				relaxed.limits.BodyBytes++
				relaxed.limits.CMSBytes++
				if _, e := relaxed.Verify(context.Background(), raw); e != nil {
					t.Fatalf("body/CMS private counterfactual: %v", e)
				}
			}
		}
	})
	t.Run("derDepth", func(t *testing.T) {
		for _, over := range []int{0, 1} {
			value := enc(t, []byte{})
			raw := makeExtra(value)
			_, depth := derSize(t, raw)
			for depth < 24+over {
				value = sequence(t, value)
				raw = makeExtra(value)
				_, depth = derSize(t, raw)
			}
			if depth != 24+over {
				t.Fatal("wrong depth witness")
			}
			check(t, raw, over == 0)
		}
	})
	t.Run("derElements", func(t *testing.T) {
		base := makeExtra(sequence(t))
		count, _ := derSize(t, base)
		for _, over := range []int{0, 1} {
			raw := makeExtra(sequence(t, bytes.Repeat([]byte{5, 0}, 8192+over-count)))
			actual, _ := derSize(t, raw)
			if actual != 8192+over {
				t.Fatal("wrong element witness")
			}
			check(t, raw, over == 0)
		}
	})
	t.Run("signedAttributes", func(t *testing.T) {
		for _, over := range []int{0, 1} {
			var extras [][]byte
			for i := 0; i < 14+over; i++ {
				extras = append(extras, attr(t, asn1.ObjectIdentifier{1, 2, 3, i}, enc(t, "ignored")))
			}
			raw := makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, extras...)
			check(t, raw, over == 0)
		}
	})
}

func TestCertificateAndChainBudgets(t *testing.T) {
	rk := newKey(t, "rsa2048")
	root := issue(t, rk, nil, nil, 1, true, x509.SHA256WithRSA)
	v := testVerifier(t, root, func() time.Time { return fixtureTime })
	lk := newKey(t, "p256")
	t.Run("certificateBytes", func(t *testing.T) {
		for _, over := range []int{0, 1} {
			tmpl := *issue(t, lk, root, rk, 3, false, x509.SHA256WithRSA)
			tmpl.Extensions = nil
			tmpl.ExtraExtensions = nil
			padding := 15000
			var cert *x509.Certificate
			for tries := 0; tries < 5; tries++ {
				tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: make([]byte, padding)}}
				der, e := x509.CreateCertificate(rand.Reader, &tmpl, root, lk.Public(), rk)
				if e != nil {
					t.Fatal(e)
				}
				cert, e = x509.ParseCertificate(der)
				if e != nil {
					t.Fatal(e)
				}
				if len(der) == 16384+over {
					break
				}
				padding += 16384 + over - len(der)
			}
			if len(cert.Raw) != 16384+over {
				t.Fatal("wrong certificate size witness")
			}
			raw := makeCMS(t, fixtureXML, cert, lk, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
			_, e := v.Verify(context.Background(), raw)
			if (e == nil) != (over == 0) {
				t.Fatalf("certificateBytes: %v", e)
			}
		}
	})
	t.Run("certificates", func(t *testing.T) {
		for _, over := range []int{0, 1} {
			parent, signer := root, rk
			var intermediates []*x509.Certificate
			for i := 0; i < 6; i++ {
				k := newKey(t, "p256")
				sa := x509.ECDSAWithSHA256
				if i == 0 {
					sa = x509.SHA256WithRSA
				}
				c := issue(t, k, parent, signer, int64(10+i), true, sa)
				intermediates = append(intermediates, c)
				parent, signer = c, k
			}
			leaf := issue(t, lk, parent, signer, 100, false, x509.ECDSAWithSHA256)
			chain := append(intermediates, root)
			if over == 1 {
				// A spare unrelated bag certificate leaves the selected path at
				// eight, so only incoming count can refuse this nine-cert bag.
				spare := issue(t, newKey(t, "p256"), root, rk, 101, false, x509.SHA256WithRSA)
				chain = append(chain, spare)
			}
			raw := makeCMS(t, fixtureXML, leaf, lk, chain, crypto.SHA256, testOIDSHA256, testOIDECDSA)
			claims, e := v.Verify(context.Background(), raw)
			if (e == nil) != (over == 0) {
				t.Fatalf("certificates: %v", e)
			}
			if over == 0 && v.Recheck(context.Background(), claims) != nil {
				t.Fatal("max chain recheck")
			}
			if over == 1 {
				relaxed := testVerifier(t, root, v.now)
				relaxed.limits.Certificates++
				c, e := relaxed.Verify(context.Background(), raw)
				if e != nil || len(c.proof.chain) != 8 {
					t.Fatalf("count-only private counterfactual: %v", e)
				}
			}
		}
	})
}

func TestIndependentChainDepthBudget(t *testing.T) {
	v, _, key, root, rk := testSetup(t)
	for _, depth := range []int{8, 9} {
		parent, signer := root, rk
		var intermediates []*x509.Certificate
		for i := 0; i < depth-2; i++ {
			k := newKey(t, "p256")
			c := issue(t, k, parent, signer, int64(10+i), true, x509.ECDSAWithSHA256)
			intermediates = append(intermediates, c)
			parent, signer = c, k
		}
		leaf := issue(t, key, parent, signer, 100, false, x509.ECDSAWithSHA256)
		// Omit the configured external root: depths 8/9 need only 7/8
		// incoming certificates. Neither vector exceeds incoming count eight.
		raw := makeCMS(t, fixtureXML, leaf, key, intermediates, crypto.SHA256, testOIDSHA256, testOIDECDSA)
		if len(intermediates)+1 > 8 {
			t.Fatal("incoming-count masking fixture")
		}
		claims, e := v.Verify(context.Background(), raw)
		if depth == 8 {
			if e != nil {
				t.Fatalf("exact chain depth: %v", e)
			}
			if len(claims.proof.chain) != 8 || v.Recheck(context.Background(), claims) != nil {
				t.Fatal("exact retained chain/recheck")
			}
		} else {
			if !errors.Is(e, ErrUnsupported) {
				t.Fatalf("independent chain-depth negative accepted or wrong refusal: %v", e)
			}
			// Identical authenticated bytes are otherwise admissible. Only this
			// private counterfactual changes depth; production JSON stays eight.
			relaxed := testVerifier(t, root, v.now)
			relaxed.limits.ChainDepth = 9
			c, e := relaxed.Verify(context.Background(), raw)
			if e != nil || len(c.proof.chain) != 9 {
				t.Fatalf("chain-only private counterfactual: %v", e)
			}
		}
	}
}
