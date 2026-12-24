// Package adefixture generates the synthetic ADE MachineInfo documents that
// the brewmdm_ade_fixture suites verify, together with the synthetic trust
// root they verify against. It replaces the hand-run qualification script
// those suites used to need: every run generates fresh keys in memory, so the
// suites need no external directory and no overlay of production source.
//
// Nothing here is trusted outside a test binary. The production verifier pins
// Apple's root and refuses every document this package signs; only
// machineinfo.NewFixtureVerifier, behind the same build tag and only inside a
// test binary, accepts RootPEM.
package adefixture

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// The signed claims every positive document carries. The UDID and the leaf
// common name are distinctive so a privacy assertion can look for them.
const (
	Serial    = "SERIAL"
	UDID      = "private-refusal-udid"
	Product   = "MacBookPro18,3"
	OSVersion = "27.0"
	LeafName  = "private-refusal-leaf"
	PlistBody = "private-refusal-plist"
)

var (
	oidData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidRSA        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
)

type identity struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// Set is one generated fixture: a synthetic root, the documents signed under
// it and a foreign root that signs the chain refusal.
type Set struct {
	// RootPEM is the synthetic trust root, for machineinfo.NewFixtureVerifier.
	RootPEM []byte
	root    identity
	files   map[string][]byte
}

// Generate makes a fresh set valid around now. plistBytes is the verifier's
// plist budget from machineinfo-limits.v1.json; the budget refusal carries one
// byte more. The positive leaf is valid from a day before now to a day after.
//
// Files: valid.cms, refusal-valid-leaf.der (the positive leaf),
// refusal-signer-shape.cms, refusal-algorithm.cms, refusal-chain.cms,
// refusal-signature.cms, refusal-plist.cms and refusal-budget.cms.
func Generate(now time.Time, plistBytes int) (*Set, error) {
	if plistBytes <= 0 {
		return nil, errors.New("adefixture: plist budget must be positive")
	}
	root, err := issue("private-refusal-root", 1, nil, true, now.Add(-24*time.Hour), now.Add(7*24*time.Hour))
	if err != nil {
		return nil, err
	}
	leaf, err := issue(LeafName, 4, &root, false, now.Add(-24*time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}
	foreignRoot, err := issue("private-refusal-foreign-root", 5, nil, true, now.Add(-24*time.Hour), now.Add(7*24*time.Hour))
	if err != nil {
		return nil, err
	}
	foreignLeaf, err := issue("private-refusal-foreign-leaf", 6, &foreignRoot, false, now.Add(-24*time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}
	body := Plist(Serial, UDID, Product, OSVersion)
	s := &Set{RootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw}), root: root, files: map[string][]byte{}}
	for name, spec := range map[string]document{
		"valid.cms":                {body: body, signer: leaf},
		"refusal-signer-shape.cms": {body: body, signer: leaf, extraSignerField: true},
		"refusal-algorithm.cms":    {body: body, signer: leaf, signerDigest: oidSHA384},
		"refusal-chain.cms":        {body: body, signer: foreignLeaf},
		"refusal-signature.cms":    {body: body, signer: leaf, flipSignature: true},
		"refusal-plist.cms":        {body: []byte(PlistBody), signer: leaf},
		"refusal-budget.cms":       {body: bytes.Repeat([]byte("x"), plistBytes+1), signer: leaf},
	} {
		raw, err := spec.sign()
		if err != nil {
			return nil, fmt.Errorf("adefixture: %s: %w", name, err)
		}
		s.files[name] = raw
	}
	s.files["refusal-valid-leaf.der"] = bytes.Clone(leaf.cert.Raw)
	return s, nil
}

// File returns a copy of one generated file.
func (s *Set) File(name string) ([]byte, bool) {
	b, ok := s.files[name]
	return bytes.Clone(b), ok
}

// Names lists the generated files in order.
func (s *Set) Names() []string {
	names := make([]string, 0, len(s.files))
	for name := range s.files {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Short signs the positive claims with a new leaf under the same root whose
// validity ends lifetime after now, for a test that waits for expiry. It
// returns the document and the leaf DER.
func (s *Set) Short(now time.Time, lifetime time.Duration) (cms, leaf []byte, err error) {
	if lifetime <= 0 {
		return nil, nil, errors.New("adefixture: lifetime must be positive")
	}
	short, err := issue("private-refusal-short-leaf", 7, &s.root, false, now.Add(-time.Hour), now.Add(lifetime))
	if err != nil {
		return nil, nil, err
	}
	cms, err = document{body: Plist(Serial, UDID, Product, OSVersion), signer: short}.sign()
	if err != nil {
		return nil, nil, err
	}
	return cms, bytes.Clone(short.cert.Raw), nil
}

// Plist is the MachineInfo property list the device signs, in the form the
// verifier's strict reader accepts.
func Plist(serial, udid, product, osVersion string) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>`)
	for _, kv := range [][2]string{{"OS_VERSION", osVersion}, {"PRODUCT", product}, {"SERIAL", serial}, {"UDID", udid}, {"VERSION", osVersion}} {
		b.WriteString("<key>" + kv[0] + "</key><string>" + kv[1] + "</string>")
	}
	b.WriteString("</dict></plist>")
	return []byte(b.String())
}

func issue(name string, serial int64, parent *identity, ca bool, notBefore, notAfter time.Time) (identity, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return identity{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: notBefore, NotAfter: notAfter, BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature, SignatureAlgorithm: x509.SHA256WithRSA}
	if ca {
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	issuerCert, signer := tmpl, crypto.Signer(key)
	if parent != nil {
		issuerCert, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, key.Public(), signer)
	if err != nil {
		return identity{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return identity{}, err
	}
	return identity{cert: cert, key: key}, nil
}

// document is one attached SignedData without signed attributes, the shape a
// Mac sends. The fault fields each break exactly one part of it.
type document struct {
	body   []byte
	signer identity
	// signerDigest, when set, replaces only the SignerInfo digest algorithm;
	// the SignedData still declares SHA-256.
	signerDigest asn1.ObjectIdentifier
	// extraSignerField appends an empty [1] to the SignerInfo, giving it six
	// elements without the [0] signed-attributes slot.
	extraSignerField bool
	// flipSignature flips the last signature bit.
	flipSignature bool
}

func (d document) sign() ([]byte, error) {
	digest := sha256.Sum256(d.body)
	signature, err := d.signer.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	if d.flipSignature {
		signature[len(signature)-1] ^= 1
	}
	signerDigest := oidSHA256
	if d.signerDigest != nil {
		signerDigest = d.signerDigest
	}
	var der encoder
	sid := der.sequence(d.signer.cert.RawIssuer, der.marshal(d.signer.cert.SerialNumber))
	fields := [][]byte{der.marshal(1), sid, der.sequence(der.marshal(signerDigest)), der.sequence(der.marshal(oidRSA)), der.marshal(signature)}
	if d.extraSignerField {
		fields = append(fields, der.wrap(0xa1))
	}
	signerInfo := der.sequence(fields...)
	content := der.sequence(der.marshal(oidData), der.wrap(0xa0, der.marshal(d.body)))
	signedData := der.sequence(der.marshal(1), der.wrap(0x31, der.sequence(der.marshal(oidSHA256))), content, der.wrap(0xa0, d.signer.cert.Raw), der.wrap(0x31, signerInfo))
	out := der.sequence(der.marshal(oidSignedData), der.wrap(0xa0, signedData))
	return out, der.err
}

// encoder keeps the first DER error so construction reads as one expression.
type encoder struct{ err error }

func (e *encoder) marshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil && e.err == nil {
		e.err = err
	}
	return b
}

func (e *encoder) wrap(tag byte, items ...[]byte) []byte {
	return e.marshal(asn1.RawValue{Class: int(tag >> 6), Tag: int(tag & 31), IsCompound: tag&32 != 0, Bytes: bytes.Join(items, nil)})
}

func (e *encoder) sequence(items ...[]byte) []byte { return e.wrap(0x30, items...) }
