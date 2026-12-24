package machineinfo

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"sort"
	"testing"
)

// RFC 5652 section 5.4: a SignerInfo without signedAttrs signs the eContent
// octets directly. Macs send exactly that, in BER, under Apple's legacy device
// identity. The keys and identifiers here are synthetic.
func TestMacShapedMachineInfoWithoutSignedAttributes(t *testing.T) {
	body := []byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>LANGUAGE</key><string>en_US</string><key>MDM_CAN_REQUEST_PSSO_CONFIG</key><true/><key>MDM_CAN_REQUEST_SOFTWARE_UPDATE</key><true/><key>OS_VERSION</key><string>27.2</string><key>PRODUCT</key><string>MacBookPro18,2</string><key>SERIAL</key><string>SYNTHETIC1</string><key>SUPPLEMENTAL_BUILD_VERSION</key><string>26B123</string><key>UDID</key><string>00000000-0000-5000-8000-000000000001</string><key>VERSION</key><string>26B123</string></dict></plist>`)
	f := newLegacyFixture(t)
	raw := appleBER(t, makeUnattributedCMS(t, body, f.leaf, f.leafKey, []*x509.Certificate{f.device, f.iphone, f.root}, crypto.SHA1, testOIDSHA1, testOIDSHA1WithRSA, nil))
	claims, e := f.v.Verify(context.Background(), raw)
	if e != nil {
		t.Fatalf("Mac-shaped MachineInfo refused: %v", e)
	}
	if claims.Serial() != "SYNTHETIC1" || claims.UDID() != "00000000-0000-5000-8000-000000000001" || claims.Metadata().Product != "MacBookPro18,2" {
		t.Fatal("lost exact signed identity")
	}
	if e = f.v.Recheck(context.Background(), claims); e != nil {
		t.Fatalf("recheck: %v", e)
	}
	// A flipped content byte must still break the signature (not the plist).
	tampered := bytes.Replace(raw, []byte("SYNTHETIC1"), []byte("SYNTHETIC2"), 1)
	if bytes.Equal(tampered, raw) {
		t.Fatal("serial not present in signed document")
	}
	if _, e = f.v.Verify(context.Background(), tampered); !errors.Is(e, ErrInvalidSignature) {
		t.Fatalf("tampered MachineInfo: %v", e)
	}
}

// makeUnattributedCMS is makeCMS with no signed attributes: the signature is
// over the digest of body itself. unsigned, when set, becomes [1] unsignedAttrs.
func makeUnattributedCMS(t *testing.T, body []byte, leaf *x509.Certificate, key crypto.Signer, chain []*x509.Certificate, h crypto.Hash, digestOID, sigOID asn1.ObjectIdentifier, unsigned []byte) []byte {
	t.Helper()
	hash := h.New()
	hash.Write(body)
	signature, e := key.Sign(rand.Reader, hash.Sum(nil), h)
	if e != nil {
		t.Fatal(e)
	}
	sid := sequence(t, leaf.RawIssuer, enc(t, leaf.SerialNumber))
	parts := [][]byte{enc(t, 1), sid, alg(t, digestOID), alg(t, sigOID), enc(t, signature)}
	if unsigned != nil {
		parts = append(parts, unsigned)
	}
	si := sequence(t, parts...)
	certs := [][]byte{leaf.Raw}
	for _, c := range chain {
		certs = append(certs, c.Raw)
	}
	sort.Slice(certs, func(i, j int) bool { return bytes.Compare(certs[i], certs[j]) < 0 })
	sd := sequence(t, enc(t, 1), set(t, alg(t, digestOID)), sequence(t, enc(t, testOIDData), wrap(t, 0xa0, enc(t, body))), wrap(t, 0xa0, certs...), set(t, si))
	return sequence(t, enc(t, testOIDSigned), wrap(t, 0xa0, sd))
}

func TestSignerInfoWithoutSignedAttributes(t *testing.T) {
	v, leaf, key, _, _ := testSetup(t)
	good := makeUnattributedCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, nil)
	claims, e := v.Verify(context.Background(), good)
	if e != nil {
		t.Fatalf("valid unattributed signature refused: %v", e)
	}
	if claims.Serial() != "serialEXACT" {
		t.Fatalf("serial %q", claims.Serial())
	}
	f := newLegacyFixture(t)
	legacy := makeUnattributedCMS(t, fixtureXML, f.leaf, f.leafKey, []*x509.Certificate{f.device, f.iphone}, crypto.SHA1, testOIDSHA1, testOIDSHA1WithRSA, nil)
	if claims, e = f.v.Verify(context.Background(), legacy); e != nil || claims.Serial() != "serialEXACT" {
		t.Fatalf("legacy unattributed signature refused: %v", e)
	}

	refused := func(name string, v *Verifier, raw []byte, want error) {
		t.Run(name, func(t *testing.T) {
			mustRefuse(t, v, raw)
			if _, e := v.Verify(context.Background(), raw); !errors.Is(e, want) {
				t.Fatalf("got %v, want %v", e, want)
			}
		})
	}
	// Signature over different content than the one attached.
	other := bytes.Replace(fixtureXML, []byte("serialEXACT"), []byte("serialOTHER"), 1)
	mismatch := makeUnattributedCMS(t, other, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, nil)
	mismatch = bytes.Replace(mismatch, other, fixtureXML, 1)
	refused("content-mismatch", v, mismatch, ErrInvalidSignature)
	// A signed-attributes style signature (over the attribute SET) with the
	// attributes stripped no longer matches the content.
	attributed := makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	stripped := rewrite(t, attributed, []int{1, 0, 4, 0}, func(b []byte) []byte {
		var r asn1.RawValue
		if rest, err := asn1.Unmarshal(b, &r); err != nil || len(rest) != 0 {
			t.Fatalf("invalid signer fixture DER: %v", err)
		}
		kids, err := children(r)
		if err != nil || len(kids) != 6 {
			t.Fatalf("unexpected signer fixture: %v", err)
		}
		return sequence(t, kids[0].FullBytes, kids[1].FullBytes, kids[2].FullBytes, kids[4].FullBytes, kids[5].FullBytes)
	})
	refused("stripped-attributes", v, stripped, ErrInvalidSignature)
	// Signature by a key that is not the signer's.
	otherKey := newKey(t, "p256")
	foreign := makeUnattributedCMS(t, fixtureXML, leaf, otherKey, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, nil)
	refused("foreign-key", v, foreign, ErrInvalidSignature)
	// Unsigned attributes stay refused, with and without signed attributes.
	unsigned := wrap(t, 0xa1, attr(t, asn1.ObjectIdentifier{1, 2, 3, 4}, enc(t, "x")))
	refused("unsigned-attributes", v, makeUnattributedCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, unsigned), ErrUnsupported)
	refused("empty-unsigned-attributes", v, makeUnattributedCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA, wrap(t, 0xa1)), ErrUnsupported)
	// Digest algorithm and sid rules are unchanged.
	refused("digest-mismatch", v, rewrite(t, good, []int{1, 0, 4, 0, 2}, func([]byte) []byte { return alg(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}) }), ErrInvalidSignature)
	refused("subject-key-id", v, rewrite(t, good, []int{1, 0, 4, 0, 1}, func([]byte) []byte { return wrap(t, 0x80, []byte{1}) }), ErrUnsupported)
	refused("signature-hash-mismatch", v, rewrite(t, good, []int{1, 0, 4, 0, 3}, func([]byte) []byte { return alg(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}) }), ErrUnsupported)
	refused("four-elements", v, rewrite(t, good, []int{1, 0, 4, 0}, func(b []byte) []byte {
		var r asn1.RawValue
		if rest, err := asn1.Unmarshal(b, &r); err != nil || len(rest) != 0 {
			t.Fatalf("invalid signer fixture DER: %v", err)
		}
		kids, _ := children(r)
		return sequence(t, kids[0].FullBytes, kids[1].FullBytes, kids[2].FullBytes, kids[3].FullBytes)
	}), ErrUnsupported)
}
