package enrol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"
)

var (
	errSyntheticACMEFreshness   = errors.New("synthetic ACME freshness refused")
	errSyntheticACMEClaims      = errors.New("synthetic ACME identity or key refused")
	errSyntheticACMEReceipt     = errors.New("synthetic ACME receipt refused")
	errSyntheticACMECertificate = errors.New("synthetic ACME certificate refused")
)

// This test-binary-only fixture has no ACME endpoint or Apple formats. The
// claims stand in for output from an attestation verifier, never a request.
// It does not model verification of an attestation chain or device eligibility.
type syntheticACMEClaims struct {
	enrolment string
	key       ed25519.PublicKey
	freshness []byte
}

// The issuer and verifier get their binding from the expected enrolment and
// order, not from the submitted certificate or receipt. The challenge is the
// per-order value; this in-memory order is exercised serially in the fixture.
type syntheticACMEBinding struct {
	enrolment string
	challenge string
}

type syntheticACMEOrder struct {
	binding  syntheticACMEBinding
	deadline time.Time
	issued   bool
}

type syntheticACMEIssuance struct {
	der, receipt []byte
}

type syntheticACMETrust struct {
	root       *x509.Certificate
	receiptKey ed25519.PublicKey
}

type syntheticACMECA struct {
	trust      syntheticACMETrust
	caKey      ed25519.PrivateKey
	receiptKey ed25519.PrivateKey
	serial     int64
}

func (ca *syntheticACMECA) issue(order *syntheticACMEOrder, claims syntheticACMEClaims, requestedKey ed25519.PublicKey, now time.Time) (syntheticACMEIssuance, error) {
	if order.binding.challenge == "" || order.issued || !now.Before(order.deadline) {
		return syntheticACMEIssuance{}, errSyntheticACMEFreshness
	}
	want := sha256.Sum256([]byte(order.binding.challenge))
	if !bytes.Equal(claims.freshness, want[:]) {
		return syntheticACMEIssuance{}, errSyntheticACMEFreshness
	}
	if order.binding.enrolment == "" || order.binding.enrolment != claims.enrolment ||
		len(claims.key) != ed25519.PublicKeySize || !bytes.Equal(claims.key, requestedKey) {
		return syntheticACMEIssuance{}, errSyntheticACMEClaims
	}

	nextSerial := ca.serial + 1
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(nextSerial),
		Subject:      pkix.Name{CommonName: "synthetic receipt fixture leaf"},
		NotBefore:    now,
		NotAfter:     ca.trust.root.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		// A fixture leaf is not an MDM or TLS identity, even under the test root.
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.trust.root, requestedKey, ca.caKey)
	if err != nil {
		return syntheticACMEIssuance{}, err
	}
	ca.serial = nextSerial
	order.issued = true
	return syntheticACMEIssuance{der: der, receipt: ed25519.Sign(ca.receiptKey, order.binding.receiptMessage(der))}, nil
}

func (binding syntheticACMEBinding) receiptMessage(der []byte) []byte {
	// Fixed-size digests give an unambiguous signed message. Using the entire
	// DER binds issuance, not merely a key that might appear on another leaf.
	message := []byte("brewmdm synthetic ACME issuance receipt\x00")
	for _, digest := range [][sha256.Size]byte{
		sha256.Sum256([]byte(binding.enrolment)),
		sha256.Sum256([]byte(binding.challenge)),
		sha256.Sum256(der),
	} {
		message = append(message, digest[:]...)
	}
	return message
}

func (trust syntheticACMETrust) verify(binding syntheticACMEBinding, issued syntheticACMEIssuance, now time.Time) (*x509.Certificate, error) {
	if binding.challenge == "" || binding.enrolment == "" || len(trust.receiptKey) != ed25519.PublicKeySize {
		return nil, errSyntheticACMEReceipt
	}
	if !ed25519.Verify(trust.receiptKey, binding.receiptMessage(issued.der), issued.receipt) {
		return nil, errSyntheticACMEReceipt
	}
	leaf, err := x509.ParseCertificate(issued.der)
	if err != nil || leaf.IsCA || trust.root == nil {
		return nil, errSyntheticACMECertificate
	}
	roots := x509.NewCertPool()
	roots.AddCert(trust.root)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		return nil, errSyntheticACMECertificate
	}
	return leaf, nil
}

func newSyntheticACMECA(t *testing.T, now time.Time) *syntheticACMECA {
	t.Helper()
	rootKey, caKey := syntheticACMEKey(t)
	receiptKey, signer := syntheticACMEKey(t)
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "synthetic receipt fixture root"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, rootKey, caKey)
	if err != nil {
		t.Fatalf("create synthetic root: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse synthetic root: %v", err)
	}
	return &syntheticACMECA{
		trust: syntheticACMETrust{root: cert, receiptKey: receiptKey}, caKey: caKey, receiptKey: signer, serial: 1,
	}
}

func syntheticACMEKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate synthetic key: %v", err)
	}
	return pub, key
}
