// Package suppliedkeytest builds messages that carry RSA public keys far larger
// than any device uses, so that a test can tell whether a route refused the key
// or worked through a verification with it.
package suppliedkeytest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
)

// Budget is ample for refusing a message and too short for a verification with
// a key of WideBits.
const Budget = 500 * time.Millisecond

// WideBits is a modulus width whose verification takes seconds. NarrowerBits
// still takes about a second and fits the tighter request limits.
const (
	WideBits     = 262144
	NarrowerBits = 176128
	// linkBits fits the certificate size limit of the machine information reader.
	linkBits = 122880
)

var (
	oidData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidSHA256      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSASHA256   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

type signedCertificate struct {
	TBS       asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

type signerInfo struct {
	Version         int
	IssuerAndSerial struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	Digest    pkix.AlgorithmIdentifier
	Algorithm pkix.AlgorithmIdentifier
	Signature []byte
}

type signedData struct {
	Version int
	Digests []pkix.AlgorithmIdentifier `asn1:"set"`
	Content struct {
		Type    asn1.ObjectIdentifier
		Content []byte `asn1:"explicit,tag:0"`
	}
	Certificates asn1.RawValue
	Signers      []signerInfo `asn1:"set"`
}

// Key is a public key with a random modulus of the given width. Nobody holds
// its private key.
func Key(t testing.TB, bits int) *rsa.PublicKey {
	t.Helper()
	modulus := new(big.Int).SetBytes(random(t, bits/8))
	modulus.SetBit(modulus, bits-1, 1)
	modulus.SetBit(modulus, 0, 1)
	return &rsa.PublicKey{N: modulus, E: 1<<31 - 1}
}

// SignedMessage is a CMS message whose one signer has a key of the given width.
func SignedMessage(t testing.TB, bits int) []byte {
	t.Helper()
	key := ecKey(t)
	certificate := issue(t, "Fixture signer", 2, Key(t, bits), "Fixture signer", key, false)
	return message(t, certificate, oidRSASHA256, signature(t, bits), [][]byte{certificate.Raw})
}

// StructureBudget is ample for refusing a message by its structure and too
// short for the CMS library to read one of Structures at the request limits.
const StructureBudget = 100 * time.Millisecond

// Structures are well-formed messages of about size bytes that hold far more
// elements, or far deeper ones, than a signed message has.
func Structures(size int) map[string][]byte {
	flat := append([]byte{0x30, 0x80}, bytes.Repeat([]byte{0x05, 0x00}, (size-4)/2)...)
	levels := (size - 3) / 4
	nested := append(bytes.Repeat([]byte{0x30, 0x80}, levels), 0x02, 0x01, 0x01)
	return map[string][]byte{
		"many elements": append(flat, 0, 0),
		"deep nesting":  append(nested, make([]byte, 2*levels)...),
	}
}

// Envelope is a correctly signed SCEP request whose content is not the
// encrypted request it should be.
func Envelope(t testing.TB, content []byte) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.NewSignedData(content)
	if err != nil {
		t.Fatal(err)
	}
	attribute := func(last int, tag int, value string) pkcs7.Attribute {
		return pkcs7.Attribute{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, last}, Value: asn1.RawValue{Tag: tag, Bytes: []byte(value)}}
	}
	certificate := issue(t, "Fixture signer", 2, &key.PublicKey, "Fixture signer", key, false)
	if err := signed.AddSigner(certificate, key, pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{
		attribute(7, asn1.TagPrintableString, "fixture"),
		attribute(2, asn1.TagPrintableString, "19"), // PKCSReq
		attribute(5, asn1.TagOctetString, "fixture nonce 16"),
	}}); err != nil {
		t.Fatal(err)
	}
	raw, err := signed.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// CheckQuick runs serve up to three times and reports an error unless one run
// finishes within StructureBudget. A busy machine can delay a single run.
func CheckQuick(t testing.TB, serve func()) {
	t.Helper()
	fastest := time.Duration(1<<63 - 1)
	for range 3 {
		started := time.Now()
		serve()
		if fastest = min(fastest, time.Since(started)); fastest <= StructureBudget {
			return
		}
	}
	t.Errorf("refusal took %s, want under %s: the whole message was read", fastest.Round(time.Millisecond), StructureBudget)
}

// Request is a certificate request for a key of the given width.
func Request(t testing.TB, bits int) *x509.CertificateRequest {
	t.Helper()
	public, err := x509.MarshalPKIXPublicKey(Key(t, bits))
	if err != nil {
		t.Fatal(err)
	}
	subject := marshal(t, pkix.Name{CommonName: "Fixture request"}.ToRDNSequence())
	der := marshal(t, struct {
		Info struct {
			Version    int
			Subject    asn1.RawValue
			PublicKey  asn1.RawValue
			Attributes asn1.RawValue
		}
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		Info: struct {
			Version    int
			Subject    asn1.RawValue
			PublicKey  asn1.RawValue
			Attributes asn1.RawValue
		}{0, asn1.RawValue{FullBytes: subject}, asn1.RawValue{FullBytes: public}, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true}},
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidRSASHA256, Parameters: asn1.NullRawValue},
		Signature: bits8(signature(t, bits)),
	})
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// Chain is a leaf with an ordinary P-256 key, followed by several certificates
// that each claim to have issued it with an oversized key.
func Chain(t testing.TB) [][]byte {
	t.Helper()
	const issuer = "Fixture issuer"
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := issue(t, "Fixture leaf", 3, &ecKey(t).PublicKey, issuer, signer, false)
	// The leaf's signature has the width that the claimed issuers need.
	chain := [][]byte{marshal(t, signedCertificate{
		TBS:       asn1.RawValue{FullBytes: leaf.RawTBSCertificate},
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidRSASHA256, Parameters: asn1.NullRawValue},
		Signature: bits8(signature(t, linkBits)),
	})}
	for serial := range int64(6) {
		chain = append(chain, issue(t, issuer, 10+serial, Key(t, linkBits), issuer, ecKey(t), true).Raw)
	}
	return chain
}

// SignedChain is a CMS message signed by the leaf of Chain.
func SignedChain(t testing.TB) []byte {
	t.Helper()
	chain := Chain(t)
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(chain, bytes.Compare)
	return message(t, leaf, oidECDSASHA256, random(t, 70), chain)
}

func message(t testing.TB, signer *x509.Certificate, algorithm asn1.ObjectIdentifier, signature []byte, certificates [][]byte) []byte {
	t.Helper()
	info := signerInfo{Version: 1, Digest: pkix.AlgorithmIdentifier{Algorithm: oidSHA256}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: algorithm}, Signature: signature}
	info.IssuerAndSerial.Issuer = asn1.RawValue{FullBytes: signer.RawIssuer}
	info.IssuerAndSerial.Serial = signer.SerialNumber
	data := signedData{
		Version: 1, Digests: []pkix.AlgorithmIdentifier{{Algorithm: oidSHA256}},
		Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: bytes.Join(certificates, nil)},
		Signers:      []signerInfo{info},
	}
	data.Content.Type, data.Content.Content = oidData, []byte("fixture")
	return marshal(t, struct {
		Type asn1.ObjectIdentifier
		Data asn1.RawValue
	}{oidSignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: marshal(t, data)}})
}

// issue makes a certificate for key, signed by signer under the issuer's name.
func issue(t testing.TB, subject string, serial int64, key any, issuer string, signer any, authority bool) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: subject}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: authority,
	}
	if authority {
		template.KeyUsage = x509.KeyUsageCertSign
	}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: issuer}}
	switch signer := signer.(type) {
	case *rsa.PrivateKey:
		parent.PublicKey = &signer.PublicKey
	case *ecdsa.PrivateKey:
		parent.PublicKey = &signer.PublicKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key, signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func ecKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signature is a random value below any modulus of the same width.
func signature(t testing.TB, bits int) []byte {
	t.Helper()
	value := random(t, bits/8)
	value[0] = 0
	return value
}

func random(t testing.TB, size int) []byte {
	t.Helper()
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return value
}

func bits8(value []byte) asn1.BitString {
	return asn1.BitString{Bytes: value, BitLength: 8 * len(value)}
}

func marshal(t testing.TB, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
