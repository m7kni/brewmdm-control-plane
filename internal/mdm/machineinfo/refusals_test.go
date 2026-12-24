package machineinfo

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"testing"
	"time"
)

// rewrite rebuilds DER lengths from a test-selected node, independently of the
// production CMS parser. Paths refer to ASN.1 children, not byte offsets.
func rewrite(t *testing.T, raw []byte, path []int, f func([]byte) []byte) []byte {
	t.Helper()
	if len(path) == 0 {
		return f(raw)
	}
	var index int
	var remaining []int
	for depth, child := range path {
		if depth == 0 {
			index = child
		} else {
			remaining = append(remaining, child)
		}
	}
	var v asn1.RawValue
	rest, e := asn1.Unmarshal(raw, &v)
	if e != nil || len(rest) != 0 {
		t.Fatal("bad test DER")
	}
	data := v.Bytes
	var parts [][]byte
	for len(data) > 0 {
		var c asn1.RawValue
		next, e := asn1.Unmarshal(data, &c)
		if e != nil {
			t.Fatal(e)
		}
		parts = append(parts, c.FullBytes)
		data = next
	}
	for i, part := range parts {
		if i == index {
			parts[i] = rewrite(t, part, remaining, f)
			return wrap(t, (v.Class<<6)|(v.Tag)|map[bool]int{true: 32, false: 0}[v.IsCompound], parts...)
		}
	}
	t.Fatal("bad test path")
	return nil
}
func testSetup(t *testing.T) (*Verifier, *x509.Certificate, crypto.Signer, *x509.Certificate, crypto.Signer) {
	t.Helper()
	rk := newKey(t, "p256")
	root := issue(t, rk, nil, nil, 1, true, x509.ECDSAWithSHA256)
	lk := newKey(t, "p256")
	leaf := issue(t, lk, root, rk, 2, false, x509.ECDSAWithSHA256)
	return testVerifier(t, root, func() time.Time { return fixtureTime }), leaf, lk, root, rk
}

// Every admitted universal primitive family has a real signed positive and
// malformed boundary vectors. Unknown attributes remain ignored after auth;
// these syntax controls do not add known attribute semantics.
func TestUnknownAttributeDERPrimitiveProfile(t *testing.T) {
	v, leaf, key, _, _ := testSetup(t)
	type vector struct {
		name string
		tag  int
		body []byte
	}
	positives := []vector{
		{"boolean-false", 1, []byte{0}}, {"boolean-true", 1, []byte{255}},
		{"integer-zero", 2, []byte{0}}, {"integer-sign", 2, []byte{0, 128}}, {"integer-negative", 2, []byte{128}},
		{"bits-empty", 3, []byte{0}}, {"bits-padding", 3, []byte{3, 0xa8}},
		{"octets-opaque", 4, []byte{0, 255}}, {"null", 5, nil}, {"oid", 6, []byte{42, 0x81, 0}},
		{"enumerated", 10, []byte{1}},
		{"utf8", 12, []byte("é😀")}, {"relative-oid", 13, []byte{0x81, 0}},
		{"numeric", 18, []byte(" 0123456789")}, {"printable", 19, []byte("AZaz09 '()+,-./:=?")},
		{"IA5-boundaries", 22, []byte{0, 0x7f}},
		{"UTC-leap", 23, []byte("000229235959Z")}, {"UTC-pivot", 23, []byte("500101000000Z")},
		{"generalized-leap", 24, []byte("20000229235959Z")}, {"generalized-fraction", 24, []byte("20261019120000.1234567890123Z")},
		{"visible-boundaries", 26, []byte{0x20, 0x7e}},
		{"universal", 28, []byte{0, 0, 0, 0x41, 0, 0x10, 0xff, 0xff}},
		{"BMP", 30, []byte{0, 0x41, 3, 0xa9}},
	}
	negatives := []vector{
		{"boolean-non-DER", 1, []byte{1}}, {"boolean-width", 1, []byte{0, 0}},
		{"integer-empty", 2, nil}, {"integer-leading-zero", 2, []byte{0, 1}}, {"integer-leading-ff", 2, []byte{255, 255}},
		{"bits-no-count", 3, nil}, {"bits-count", 3, []byte{8, 0}}, {"bits-empty-padding", 3, []byte{1}}, {"bits-nonzero-padding", 3, []byte{3, 0xab}},
		{"null-content", 5, []byte{0}}, {"oid-empty", 6, nil}, {"oid-unfinished", 6, []byte{42, 0x81}}, {"oid-nonminimal", 6, []byte{42, 0x80, 0}},
		{"enumerated-nonminimal", 10, []byte{0, 1}},
		{"utf8-overlong", 12, []byte{0xc0, 0x80}}, {"utf8-surrogate", 12, []byte{0xed, 0xa0, 0x80}},
		{"relative-oid-empty", 13, nil}, {"relative-oid-nonminimal", 13, []byte{0x80, 0}},
		{"numeric-letter", 18, []byte("1A")}, {"numeric-tab", 18, []byte("1\t")},
		{"printable-at", 19, []byte("@")}, {"printable-underscore", 19, []byte("_")},
		{"IA5-high-bit", 22, []byte{255}},
		{"UTC-impossible-day", 23, []byte("260230120000Z")}, {"UTC-nonleap", 23, []byte("250229120000Z")},
		{"UTC-no-seconds", 23, []byte("2610191200Z")}, {"UTC-hour", 23, []byte("261019240000Z")},
		{"UTC-minute", 23, []byte("261019126000Z")}, {"UTC-second", 23, []byte("261019120060Z")},
		{"generalized-impossible-day", 24, []byte("20260230120000Z")}, {"generalized-year-zero", 24, []byte("00000101120000Z")},
		{"generalized-offset", 24, []byte("20261019120000+0000")}, {"generalized-fraction-zero", 24, []byte("20261019120000.10Z")},
		{"generalized-comma", 24, []byte("20261019120000,1Z")},
		{"visible-control", 26, []byte{0x1f}}, {"visible-high", 26, []byte{0x7f}},
		{"universal-width", 28, []byte{0}}, {"universal-surrogate", 28, []byte{0, 0, 0xd8, 0}}, {"universal-range", 28, []byte{0, 0x11, 0, 0}},
		{"BMP-width", 30, []byte{0}}, {"BMP-surrogate", 30, []byte{0xd8, 0}},
	}
	verify := func(value []byte) (VerifiedClaims, error) {
		return v.Verify(context.Background(), makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, attr(t, asn1.ObjectIdentifier{1, 2, 3, 99}, value)))
	}
	for _, tc := range positives {
		t.Run("positive/"+tc.name, func(t *testing.T) {
			c, e := verify(enc(t, asn1.RawValue{Tag: tc.tag, Bytes: tc.body}))
			if e != nil || c.Serial() != "serialEXACT" {
				t.Fatalf("valid unknown primitive: %v", e)
			}
		})
	}
	// Empty strings are valid. Application/context/private tags are opaque
	// without a schema; constructed values still recurse through this profile.
	for _, number := range []int{12, 18, 19, 22, 26, 28, 30} {
		if _, e := verify(enc(t, asn1.RawValue{Tag: number})); e != nil {
			t.Fatalf("empty string %d: %v", number, e)
		}
	}
	for _, class := range []int{1, 2, 3} {
		if _, e := verify(enc(t, asn1.RawValue{Class: class, Tag: 201, Bytes: []byte{255}})); e != nil {
			t.Fatal(e)
		}
	}
	for _, tc := range negatives {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			_, e := verify(enc(t, asn1.RawValue{Tag: tc.tag, Bytes: tc.body}))
			if !errors.Is(e, ErrInvalidDocument) {
				t.Fatalf("malformed universal primitive accepted or wrong refusal: %v", e)
			}
		})
	}
	// Declared v1 subset: REAL, legacy stateful strings/descriptors, newer time
	// and IRI forms, and unsupported universal constructed types never fall
	// through unchecked. This is not a complete ASN.1 type implementation.
	for _, number := range []int{7, 9, 14, 20, 21, 25, 27, 31, 32, 33, 34, 35, 36} {
		_, e := verify(enc(t, asn1.RawValue{Tag: number, Bytes: []byte("x")}))
		if !errors.Is(e, ErrUnsupported) {
			t.Fatalf("unsupported universal %d: %v", number, e)
		}
	}
	for _, number := range []int{8, 11, 29} {
		_, e := verify(enc(t, asn1.RawValue{Tag: number, IsCompound: true, Bytes: enc(t, 1)}))
		if !errors.Is(e, ErrUnsupported) {
			t.Fatalf("unsupported constructed universal %d: %v", number, e)
		}
	}
	if _, e := verify(sequence(t, enc(t, asn1.RawValue{Tag: 22, Bytes: []byte{255}}))); !errors.Is(e, ErrInvalidDocument) {
		t.Fatalf("nested IA5 refusal: %v", e)
	}
}

func TestCMSRefusalsAndParameters(t *testing.T) {
	v, leaf, key, root, rk := testSetup(t)
	raw := makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	si := []int{1, 0, 4, 0}
	change := func(path []int, replacement []byte) []byte {
		return rewrite(t, raw, path, func([]byte) []byte { return replacement })
	}
	cases := map[string][]byte{
		"content":            bytes.Replace(raw, []byte("serialEXACT"), []byte("serialWRONG"), 1),
		"trailing":           append(bytes.Clone(raw), 0),
		"outer-OID":          change([]int{0}, enc(t, testOIDData)),
		"SignedData-version": change([]int{1, 0, 0}, enc(t, 3)),
	}
	// Keep path construction explicit: SignerInfo-v1 and issuer/serial only.
	cases["SignerInfo-version"] = change([]int{1, 0, 4, 0, 0}, enc(t, 3))
	cases["subject-key-id"] = change([]int{1, 0, 4, 0, 1}, wrap(t, 0x80, []byte{1}))
	cases["digest-mismatch"] = change([]int{1, 0, 4, 0, 2}, alg(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}))
	cases["signature-hash-mismatch"] = change([]int{1, 0, 4, 0, 4}, alg(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}))
	cases["ECDSA-NULL"] = change([]int{1, 0, 4, 0, 4}, sequence(t, enc(t, testOIDECDSA), []byte{5, 0}))
	cases["digest-illegal-params"] = change([]int{1, 0, 1}, set(t, sequence(t, enc(t, testOIDSHA256), enc(t, 1))))
	cases["no-attrs"] = change([]int{1, 0, 4, 0, 3}, wrap(t, 0xa0))
	cases["detached"] = change([]int{1, 0, 2}, sequence(t, enc(t, testOIDData)))
	cases["unsigned-attrs"] = rewrite(t, raw, si, func(b []byte) []byte {
		var r asn1.RawValue
		if rest, err := asn1.Unmarshal(b, &r); err != nil || len(rest) != 0 {
			t.Fatalf("invalid signer fixture DER: %v", err)
		}
		return sequence(t, r.Bytes, wrap(t, 0xa1))
	})
	cases["two-signers"] = rewrite(t, raw, []int{1, 0, 4}, func(b []byte) []byte {
		var r asn1.RawValue
		if rest, err := asn1.Unmarshal(b, &r); err != nil || len(rest) != 0 {
			t.Fatalf("invalid signer set fixture DER: %v", err)
		}
		return set(t, r.Bytes, r.Bytes)
	})
	cases["indefinite"] = []byte{0x30, 0x80, 0, 0}
	cases["nonminimal-length"] = []byte{0x30, 0x81, 0}
	cases["nonminimal-integer"] = change([]int{1, 0, 0}, []byte{2, 2, 0, 1})
	cases["duplicate-attribute"] = makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, attr(t, oidContentType, enc(t, testOIDData)))
	cases["bad-signingTime"] = makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, attr(t, oidSigningTime, enc(t, "not-time")))
	ambiguous := issue(t, newKey(t, "p256"), root, rk, 2, false, x509.ECDSAWithSHA256)
	cases["ambiguous-issuer-serial"] = makeCMS(t, fixtureXML, leaf, key, []*x509.Certificate{ambiguous}, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	ca := issue(t, key, root, rk, 3, true, x509.ECDSAWithSHA256)
	cases["CA-signer"] = makeCMS(t, fixtureXML, ca, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	for name, b := range cases {
		t.Run(name, func(t *testing.T) { mustRefuse(t, v, b) })
	}
	// Unique unknown signed attributes are authenticated then ignored. signingTime
	// deliberately predates the leaf and cannot act as a chain-validation clock.
	positive := makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, attr(t, oidSigningTime, enc(t, fixtureTime.Add(-24*time.Hour))), attr(t, asn1.ObjectIdentifier{1, 2, 3, 4}, enc(t, "bounded")))
	if _, e := v.Verify(context.Background(), positive); e != nil {
		t.Fatal(e)
	}
	// RSA absent and NULL parameters in both algorithm positions.
	rsaKey := newKey(t, "rsa2048")
	rsaLeaf := issue(t, rsaKey, root, rk, 4, false, x509.ECDSAWithSHA256)
	rsaRaw := makeCMS(t, fixtureXML, rsaLeaf, rsaKey, nil, crypto.SHA256, testOIDSHA256, testOIDRSA)
	for _, sigOID := range []asn1.ObjectIdentifier{testOIDRSA, {1, 2, 840, 113549, 1, 1, 11}} {
		nullParams := rewrite(t, rsaRaw, []int{1, 0, 4, 0, 4}, func([]byte) []byte { return sequence(t, enc(t, sigOID), []byte{5, 0}) })
		if _, e := v.Verify(context.Background(), nullParams); e != nil {
			t.Fatal(e)
		}
	}
	invalidRSA := rewrite(t, rsaRaw, []int{1, 0, 4, 0, 4}, func([]byte) []byte { return sequence(t, enc(t, testOIDRSA), enc(t, 1)) })
	mustRefuse(t, v, invalidRSA)
}

func TestPrivateLineageCopiesRecheckAndProductionPin(t *testing.T) {
	v, leaf, key, root, rk := testSetup(t)
	raw := makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	claims, e := v.Verify(context.Background(), raw)
	if e != nil {
		t.Fatal(e)
	}
	metadata := claims.Metadata()
	metadata.Product = "changed"
	evidence := claims.Evidence()
	evidence.AnchorDigest[0] ^= 1
	if claims.Metadata().Product == metadata.Product || claims.Evidence() == evidence {
		t.Fatal("getters exposed mutable owner state")
	}
	for i := range raw {
		raw[i] = 0
	}
	if e = v.Recheck(context.Background(), claims); e != nil {
		t.Fatal("retained input alias", e)
	}
	copyVerifier := *v
	for _, owner := range []*Verifier{&copyVerifier, testVerifier(t, root, func() time.Time { return fixtureTime })} {
		if owner.Recheck(context.Background(), claims) == nil {
			t.Fatal("copied/different owner accepted")
		}
	}
	if v.Recheck(context.Background(), VerifiedClaims{}) == nil {
		t.Fatal("zero accepted")
	}
	originalPolicy := claims.proof.policy
	claims.proof.policy = "different-policy"
	if v.Recheck(context.Background(), claims) == nil {
		t.Fatal("policy mismatch")
	}
	claims.proof.policy = originalPolicy
	v.now = func() time.Time { return fixtureTime.Add(2 * time.Hour) }
	if v.Recheck(context.Background(), claims) == nil {
		t.Fatal("post-wait expiry accepted")
	}
	v.now = func() time.Time { return fixtureTime.Add(-2 * time.Hour) }
	if v.Recheck(context.Background(), claims) == nil {
		t.Fatal("not-yet-valid accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v.Recheck(ctx, claims) == nil {
		t.Fatal("cancellation accepted")
	}
	production, e := NewVerifier()
	if e != nil {
		t.Fatal(e)
	}
	if production.anchor == sha256.Sum256(root.Raw) {
		t.Fatal("factory installed synthetic trust")
	}
	mustRefuse(t, production, makeCMS(t, fixtureXML, leaf, key, []*x509.Certificate{root}, crypto.SHA256, testOIDSHA256, testOIDECDSA))
	// The only production factory enforces the DER pin even if its embedded PEM
	// were replaced. This mutation is private to a sequential package test.
	saved := publicRoot
	publicRoot = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	defer func() { publicRoot = saved }()
	if _, e := NewVerifier(); !errors.Is(e, ErrUnavailable) {
		t.Fatal("synthetic production anchor accepted")
	}
	// A leaf with a non-server EKU is not refused by an invented default purpose.
	tmpl := *leaf
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	tmpl.UnknownExtKeyUsage = nil
	tmpl.Extensions = nil
	tmpl.ExtraExtensions = nil
	b, e := x509.CreateCertificate(rand.Reader, &tmpl, root, key.Public(), rk)
	if e != nil {
		t.Fatal(e)
	}
	clientLeaf, e := x509.ParseCertificate(b)
	if e != nil {
		t.Fatal(e)
	}
	v.now = func() time.Time { return fixtureTime }
	if _, e = v.Verify(context.Background(), makeCMS(t, fixtureXML, clientLeaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)); e != nil {
		t.Fatal("invented server EKU requirement", e)
	}
	tmpl.KeyUsage = x509.KeyUsageKeyEncipherment
	b, e = x509.CreateCertificate(rand.Reader, &tmpl, root, key.Public(), rk)
	if e != nil {
		t.Fatal(e)
	}
	badUsage, e := x509.ParseCertificate(b)
	if e != nil {
		t.Fatal(e)
	}
	mustRefuse(t, v, makeCMS(t, fixtureXML, badUsage, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA))
}
