package machineinfo

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"
)

func TestRecheckEveryChainLinkAtLaterServerClock(t *testing.T) {
	for _, expire := range []string{"root", "intermediate"} {
		t.Run(expire, func(t *testing.T) {
			v, _, lk, root, rk := testSetup(t)
			if expire == "root" {
				tmpl := *root
				tmpl.NotAfter = fixtureTime.Add(10 * time.Minute)
				tmpl.Extensions = nil
				raw, e := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, rk.Public(), rk)
				if e != nil {
					t.Fatal(e)
				}
				root, e = x509.ParseCertificate(raw)
				if e != nil {
					t.Fatal(e)
				}
				v = testVerifier(t, root, func() time.Time { return fixtureTime })
			}
			ik := newKey(t, "p256")
			intermediate := issue(t, ik, root, rk, 20, true, x509.ECDSAWithSHA256)
			if expire == "intermediate" {
				tmpl := *intermediate
				tmpl.NotAfter = fixtureTime.Add(10 * time.Minute)
				tmpl.Extensions = nil
				raw, e := x509.CreateCertificate(rand.Reader, &tmpl, root, ik.Public(), rk)
				if e != nil {
					t.Fatal(e)
				}
				intermediate, e = x509.ParseCertificate(raw)
				if e != nil {
					t.Fatal(e)
				}
			}
			leaf := issue(t, lk, intermediate, ik, 21, false, x509.ECDSAWithSHA256)
			c, e := v.Verify(context.Background(), makeCMS(t, fixtureXML, leaf, lk, []*x509.Certificate{intermediate}, crypto.SHA256, testOIDSHA256, testOIDECDSA))
			if e != nil {
				t.Fatal(e)
			}
			v.now = func() time.Time { return fixtureTime.Add(11 * time.Minute) }
			if !v.now().Before(leaf.NotAfter) {
				t.Fatal("fixture must keep leaf current")
			}
			if v.Recheck(context.Background(), c) == nil {
				t.Fatal("retained chain link expiry bypassed")
			}
		})
	}
}
