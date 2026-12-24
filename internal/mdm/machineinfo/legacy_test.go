package machineinfo

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"runtime"
	"testing"
	"time"
)

var testOIDSHA1 = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
var testOIDSHA1WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}

type legacyFixture struct {
	v                    *Verifier
	root, iphone, device *x509.Certificate
	deviceKey            *rsa.PrivateKey
	leaf                 *x509.Certificate
	leafKey              *rsa.PrivateKey
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, e := rsa.GenerateKey(rand.Reader, bits)
	if e != nil {
		t.Fatal(e)
	}
	return k
}

// issueLegacy mirrors Apple's legacy iPhone identity: RSA keys, SHA-1 links and
// intermediates whose validity ended long ago.
func issueLegacy(t *testing.T, key *rsa.PrivateKey, parent *x509.Certificate, signer *rsa.PrivateKey, n int64, name string, ca bool, notBefore, notAfter time.Time, sa x509.SignatureAlgorithm) *x509.Certificate {
	t.Helper()
	usage := x509.KeyUsageDigitalSignature
	if ca {
		usage |= x509.KeyUsageCertSign
	}
	return issueLegacyUsage(t, key, parent, signer, n, name, ca, notBefore, notAfter, sa, usage)
}

func issueLegacyUsage(t *testing.T, key *rsa.PrivateKey, parent *x509.Certificate, signer *rsa.PrivateKey, n int64, name string, ca bool, notBefore, notAfter time.Time, sa x509.SignatureAlgorithm, usage x509.KeyUsage) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: name}, NotBefore: notBefore, NotAfter: notAfter, BasicConstraintsValid: true, IsCA: ca, KeyUsage: usage, SignatureAlgorithm: sa}
	if parent == nil {
		parent, signer = tmpl, key
	}
	b, e := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if e != nil {
		t.Fatal(e)
	}
	c, e := x509.ParseCertificate(b)
	if e != nil {
		t.Fatal(e)
	}
	return c
}

func newLegacyFixture(t *testing.T) legacyFixture {
	t.Helper()
	old := time.Date(2007, 4, 12, 0, 0, 0, 0, time.UTC)
	rootKey, iphoneKey, deviceKey, leafKey := rsaKey(t, 2048), rsaKey(t, 2048), rsaKey(t, 1024), rsaKey(t, 1024)
	root := issueLegacy(t, rootKey, nil, nil, 1, "synthetic root", true, old, fixtureTime.AddDate(10, 0, 0), x509.SHA1WithRSA)
	iphone := issueLegacy(t, iphoneKey, root, rootKey, 2, "synthetic iPhone CA", true, old, old.AddDate(15, 0, 0), x509.SHA1WithRSA)
	device := issueLegacy(t, deviceKey, iphone, iphoneKey, 3, "synthetic Device CA", true, old, old.AddDate(7, 0, 0), x509.SHA1WithRSA)
	leaf := issueLegacy(t, leafKey, device, deviceKey, 4, "synthetic device", false, fixtureTime.Add(-time.Hour), fixtureTime.AddDate(3, 0, 0), x509.SHA1WithRSA)
	v := testVerifier(t, root, func() time.Time { return fixtureTime })
	a, e := newLegacyAnchors(root, iphone, device)
	if e != nil {
		t.Fatalf("legacy anchors: %v", e)
	}
	v.legacy = a
	return legacyFixture{v: v, root: root, iphone: iphone, device: device, deviceKey: deviceKey, leaf: leaf, leafKey: leafKey}
}

func (f legacyFixture) sign(t *testing.T, leaf *x509.Certificate, key crypto.Signer, chain ...*x509.Certificate) []byte {
	t.Helper()
	if chain == nil {
		chain = []*x509.Certificate{f.device, f.iphone}
	}
	return makeCMS(t, fixtureXML, leaf, key, chain, crypto.SHA1, testOIDSHA1, testOIDSHA1WithRSA)
}

// indefinite re-encodes a DER element as BER with an indefinite length,
// copying its children verbatim.
func indefinite(t *testing.T, der []byte, inner func([]asn1.RawValue) [][]byte) []byte {
	t.Helper()
	var top asn1.RawValue
	if _, e := asn1.Unmarshal(der, &top); e != nil {
		t.Fatal(e)
	}
	kids, e := children(top)
	if e != nil {
		t.Fatal(e)
	}
	parts := make([][]byte, len(kids))
	for i, k := range kids {
		parts[i] = k.FullBytes
	}
	if inner != nil {
		parts = inner(kids)
	}
	out := []byte{der[0], 0x80}
	for _, p := range parts {
		out = append(out, p...)
	}
	return append(out, 0, 0)
}

// appleBER reshapes a DER SignedData the way an iPhone sends it: indefinite
// ContentInfo, [0], SignedData, encapContentInfo and eContent wrappers, with the
// content as a constructed OCTET STRING split into two chunks.
func appleBER(t *testing.T, der []byte) []byte {
	t.Helper()
	return indefinite(t, der, func(ci []asn1.RawValue) [][]byte {
		wrapper := indefinite(t, ci[1].FullBytes, func(w []asn1.RawValue) [][]byte {
			sd := indefinite(t, w[0].FullBytes, func(s []asn1.RawValue) [][]byte {
				encap := indefinite(t, s[2].FullBytes, func(e []asn1.RawValue) [][]byte {
					var octets []byte
					if _, err := asn1.Unmarshal(e[1].Bytes, &octets); err != nil {
						t.Fatal(err)
					}
					half := len(octets) / 2
					chunked := []byte{0x24, 0x80}
					chunked = append(chunked, enc(t, octets[:half])...)
					chunked = append(chunked, enc(t, octets[half:])...)
					chunked = append(chunked, 0, 0)
					eContent := append(append([]byte{0xa0, 0x80}, chunked...), 0, 0)
					return [][]byte{e[0].FullBytes, eContent}
				})
				return [][]byte{s[0].FullBytes, s[1].FullBytes, encap, s[3].FullBytes, s[4].FullBytes}
			})
			return [][]byte{sd}
		})
		return [][]byte{ci[0].FullBytes, wrapper}
	})
}

func TestLegacyAppleDeviceIdentityAccepted(t *testing.T) {
	f := newLegacyFixture(t)
	der := f.sign(t, f.leaf, f.leafKey)
	for name, raw := range map[string][]byte{"der": der, "apple-ber": appleBER(t, der)} {
		t.Run(name, func(t *testing.T) {
			claims, e := f.v.Verify(context.Background(), raw)
			if e != nil {
				t.Fatalf("legacy Apple device identity refused: %v", e)
			}
			if claims.Serial() != "serialEXACT" || claims.UDID() != "udid-EXACT" {
				t.Fatal("lost exact signed identity")
			}
			if e = f.v.Recheck(context.Background(), claims); e != nil {
				t.Fatalf("recheck: %v", e)
			}
		})
	}
}

func TestLegacyPathRefusals(t *testing.T) {
	f := newLegacyFixture(t)
	refuse := func(t *testing.T, v *Verifier, raw []byte) {
		t.Helper()
		if got, e := v.Verify(context.Background(), raw); e == nil || got != (VerifiedClaims{}) {
			t.Fatal("accepted")
		}
	}
	t.Run("no-legacy-anchors", func(t *testing.T) {
		plain := testVerifier(t, f.root, func() time.Time { return fixtureTime })
		refuse(t, plain, f.sign(t, f.leaf, f.leafKey))
	})
	t.Run("unpinned-device-ca", func(t *testing.T) {
		otherKey := rsaKey(t, 1024)
		// Same subject as the pinned Device CA, different key and bytes.
		other := issueLegacy(t, otherKey, nil, nil, 9, "synthetic Device CA", true, f.device.NotBefore, f.device.NotAfter, x509.SHA1WithRSA)
		leaf := issueLegacy(t, f.leafKey, other, otherKey, 10, "synthetic device", false, fixtureTime.Add(-time.Hour), fixtureTime.AddDate(1, 0, 0), x509.SHA1WithRSA)
		refuse(t, f.v, f.sign(t, leaf, f.leafKey, other, f.iphone))
		refuse(t, f.v, f.sign(t, leaf, f.leafKey))
	})
	t.Run("leaf-expired", func(t *testing.T) {
		leaf := issueLegacy(t, f.leafKey, f.device, f.deviceKey, 11, "synthetic device", false, fixtureTime.AddDate(-4, 0, 0), fixtureTime.AddDate(-1, 0, 0), x509.SHA1WithRSA)
		refuse(t, f.v, f.sign(t, leaf, f.leafKey))
	})
	t.Run("leaf-not-yet-valid", func(t *testing.T) {
		leaf := issueLegacy(t, f.leafKey, f.device, f.deviceKey, 12, "synthetic device", false, fixtureTime.Add(time.Hour), fixtureTime.AddDate(1, 0, 0), x509.SHA1WithRSA)
		refuse(t, f.v, f.sign(t, leaf, f.leafKey))
	})
	t.Run("leaf-is-ca", func(t *testing.T) {
		leaf := issueLegacy(t, f.leafKey, f.device, f.deviceKey, 13, "synthetic device", true, fixtureTime.Add(-time.Hour), fixtureTime.AddDate(1, 0, 0), x509.SHA1WithRSA)
		refuse(t, f.v, f.sign(t, leaf, f.leafKey))
	})
	t.Run("leaf-key-outside-legacy-sizes", func(t *testing.T) {
		key := rsaKey(t, 3072)
		leaf := issueLegacy(t, key, f.device, f.deviceKey, 14, "synthetic device", false, fixtureTime.Add(-time.Hour), fixtureTime.AddDate(1, 0, 0), x509.SHA1WithRSA)
		refuse(t, f.v, f.sign(t, leaf, key))
	})
	t.Run("unknown-extra-certificate", func(t *testing.T) {
		stranger := issueLegacy(t, rsaKey(t, 2048), nil, nil, 15, "stranger", true, fixtureTime.Add(-time.Hour), fixtureTime.AddDate(1, 0, 0), x509.SHA256WithRSA)
		refuse(t, f.v, f.sign(t, f.leaf, f.leafKey, f.device, f.iphone, stranger))
	})
	t.Run("sha256-cms-with-legacy-leaf", func(t *testing.T) {
		refuse(t, f.v, makeCMS(t, fixtureXML, f.leaf, f.leafKey, []*x509.Certificate{f.device, f.iphone}, crypto.SHA256, testOIDSHA256, testOIDRSA))
	})
	t.Run("sha1-cms-outside-legacy-chain", func(t *testing.T) {
		key := rsaKey(t, 2048)
		self := issueLegacy(t, key, nil, nil, 16, "self-issued", false, fixtureTime.Add(-time.Hour), fixtureTime.AddDate(1, 0, 0), x509.SHA1WithRSA)
		refuse(t, f.v, makeCMS(t, fixtureXML, self, key, nil, crypto.SHA1, testOIDSHA1, testOIDSHA1WithRSA))
	})
	t.Run("leaf-without-digital-signature", func(t *testing.T) {
		leaf := issueLegacyUsage(t, f.leafKey, f.device, f.deviceKey, 18, "synthetic device", false, fixtureTime.Add(-time.Hour), fixtureTime.AddDate(1, 0, 0), x509.SHA1WithRSA, x509.KeyUsageKeyEncipherment)
		refuse(t, f.v, f.sign(t, leaf, f.leafKey))
	})
	t.Run("sha1-digest-with-sha256-signature-oid", func(t *testing.T) {
		refuse(t, f.v, makeCMS(t, fixtureXML, f.leaf, f.leafKey, []*x509.Certificate{f.device, f.iphone}, crypto.SHA1, testOIDSHA1, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}))
	})
	t.Run("chain-depth-budget", func(t *testing.T) {
		shallow := *f.v
		shallow.limits.ChainDepth = 3
		refuse(t, &shallow, f.sign(t, f.leaf, f.leafKey))
	})
	t.Run("tampered-content", func(t *testing.T) {
		raw := appleBER(t, f.sign(t, f.leaf, f.leafKey))
		tampered := bytes.Replace(raw, []byte("serialEXACT"), []byte("serialOTHER"), 1)
		if bytes.Equal(raw, tampered) {
			t.Fatal("tamper missed content")
		}
		if _, e := f.v.Verify(context.Background(), tampered); !errors.Is(e, ErrInvalidSignature) {
			t.Fatalf("tampered legacy content: %v", e)
		}
	})
}

func TestLegacyAnchorsRequireRootSignedPins(t *testing.T) {
	f := newLegacyFixture(t)
	if _, e := newLegacyAnchors(f.root, f.device, f.iphone); !errors.Is(e, ErrUnavailable) {
		t.Fatal("swapped intermediates accepted")
	}
	otherRoot := issueLegacy(t, rsaKey(t, 2048), nil, nil, 20, "other root", true, f.root.NotBefore, f.root.NotAfter, x509.SHA1WithRSA)
	if _, e := newLegacyAnchors(otherRoot, f.iphone, f.device); !errors.Is(e, ErrUnavailable) {
		t.Fatal("intermediates under another root accepted")
	}
	if _, e := pinnedCertificate(legacyDeviceCAPEM, legacyIPhoneCAPin); !errors.Is(e, ErrUnavailable) {
		t.Fatal("pin mismatch accepted")
	}
	v, e := NewVerifier()
	if e != nil || v.legacy == nil {
		t.Fatalf("production verifier must load the pinned Apple iPhone intermediates: %v", e)
	}
}

func TestNormaliseBERBoundaries(t *testing.T) {
	b, e := loadLimits()
	if e != nil {
		t.Fatal(e)
	}
	der := sequence(t, enc(t, 1), enc(t, []byte("abc")))
	if got, e := normaliseBER(der, b); e != nil || !bytes.Equal(got, der) {
		t.Fatal("DER must pass through unchanged")
	}
	ber := append(append([]byte{0x30, 0x80}, append(enc(t, 1), 0x24, 0x80)...), append(append(enc(t, []byte("a")), enc(t, []byte("bc"))...), 0, 0, 0, 0)...)
	if got, e := normaliseBER(ber, b); e != nil || !bytes.Equal(got, der) {
		t.Fatalf("indefinite SEQUENCE with chunked OCTET STRING: %x %v", got, e)
	}
	for name, in := range map[string][]byte{
		"primitive-indefinite":       {0x04, 0x80, 0x01, 0x00, 0x00},
		"missing-eoc":                {0x30, 0x80, 0x02, 0x01, 0x01},
		"trailing-bytes":             append(bytes.Clone(der), 0x00),
		"octet-chunk-not-octets":     {0x24, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00},
		"truncated-definite":         {0x30, 0x05, 0x02, 0x01},
		"high-tag-number":            {0x1f, 0x81, 0x00, 0x00},
		"length-of-length-too-large": {0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00},
	} {
		if _, e := normaliseBER(in, b); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
	deep := []byte{}
	for i := 0; i <= b.DERDepth+1; i++ {
		deep = append(deep, 0x30, 0x80)
	}
	for i := 0; i <= b.DERDepth+1; i++ {
		deep = append(deep, 0, 0)
	}
	if _, e := normaliseBER(deep, b); !errors.Is(e, ErrUnsupported) {
		t.Fatalf("depth budget: %v", e)
	}
}

func TestLegacyAnchorsRequireCAIntermediates(t *testing.T) {
	old := time.Date(2007, 4, 12, 0, 0, 0, 0, time.UTC)
	rootKey, iphoneKey, deviceKey := rsaKey(t, 2048), rsaKey(t, 2048), rsaKey(t, 1024)
	root := issueLegacy(t, rootKey, nil, nil, 1, "synthetic root", true, old, fixtureTime.AddDate(10, 0, 0), x509.SHA1WithRSA)
	iphone := issueLegacy(t, iphoneKey, root, rootKey, 2, "synthetic iPhone CA", true, old, old.AddDate(15, 0, 0), x509.SHA1WithRSA)
	for name, device := range map[string]*x509.Certificate{
		"not-ca":           issueLegacyUsage(t, deviceKey, iphone, iphoneKey, 3, "synthetic Device CA", false, old, old.AddDate(7, 0, 0), x509.SHA1WithRSA, x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign),
		"no-cert-sign":     issueLegacyUsage(t, deviceKey, iphone, iphoneKey, 4, "synthetic Device CA", true, old, old.AddDate(7, 0, 0), x509.SHA1WithRSA, x509.KeyUsageDigitalSignature),
		"key-out-of-range": issueLegacy(t, rsaKey(t, 3072), iphone, iphoneKey, 5, "synthetic Device CA", true, old, old.AddDate(7, 0, 0), x509.SHA1WithRSA),
	} {
		if _, e := newLegacyAnchors(root, iphone, device); !errors.Is(e, ErrUnavailable) {
			t.Errorf("%s intermediate accepted", name)
		}
	}
	if _, e := newLegacyAnchors(root, iphone, issueLegacy(t, deviceKey, iphone, iphoneKey, 6, "synthetic Device CA", true, old, old.AddDate(7, 0, 0), x509.SHA1WithRSA)); e != nil {
		t.Fatalf("control: valid intermediates refused: %v", e)
	}
}

func TestNormaliseBERBoundsMemoryAndNesting(t *testing.T) {
	b, e := loadLimits()
	if e != nil {
		t.Fatal(e)
	}
	payload := make([]byte, 1<<20-64)
	inner := enc(t, payload)
	nested := func(levels int) []byte {
		out := bytes.Clone(inner)
		for i := 0; i < levels; i++ {
			out = append(append([]byte{0x30, 0x80}, out...), 0, 0)
		}
		return out
	}
	deep := nested(maxIndefiniteDepth + 1)
	ok := nested(maxIndefiniteDepth)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if _, e := normaliseBER(deep, b); !errors.Is(e, ErrUnsupported) {
		t.Fatalf("indefinite nesting beyond the cap: %v", e)
	}
	got, e := normaliseBER(ok, b)
	runtime.ReadMemStats(&after)
	if e != nil || len(got) > len(ok)+berGrowthSlack {
		t.Fatalf("nesting at the cap: %v", e)
	}
	// One output buffer of about the input size, never a copy per level.
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 3*uint64(len(ok)) {
		t.Fatalf("normalising %d bytes allocated %d", len(ok), grew)
	}
	for name, in := range map[string][]byte{
		"indefinite-octet-chunk":  {0x24, 0x80, 0x24, 0x80, 0x04, 0x01, 0x61, 0x00, 0x00, 0x00, 0x00},
		"constructed-octet-chunk": {0x24, 0x80, 0x24, 0x03, 0x04, 0x01, 0x61, 0x00, 0x00},
		"four-length-octets":      {0x04, 0x84, 0x00, 0x00, 0x00, 0x01, 0x61},
	} {
		if _, e := normaliseBER(in, b); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
