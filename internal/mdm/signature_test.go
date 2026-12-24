package mdm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
)

func TestSignatureVerifierAcceptsRealDetachedCMSInsideSkew(t *testing.T) {
	t.Parallel()

	body := []byte("signed MDM request")
	header, certificate := realDetachedSignature(t, body)
	verifier, err := NewSignatureVerifier(30 * time.Second)
	if err != nil {
		t.Fatalf("NewSignatureVerifier() error = %v", err)
	}
	verifier.now = func() time.Time { return certificate.NotAfter.Add(30 * time.Second) }

	got, err := verifier.Verify(header, body)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if got.SerialNumber.Cmp(certificate.SerialNumber) != 0 {
		t.Fatalf("signer serial = %s, want %s", got.SerialNumber, certificate.SerialNumber)
	}
}

func TestSignatureVerifierRejectsRealDetachedCMSOutsideSkew(t *testing.T) {
	t.Parallel()

	body := []byte("signed MDM request")
	header, certificate := realDetachedSignature(t, body)
	verifier, err := NewSignatureVerifier(30 * time.Second)
	if err != nil {
		t.Fatalf("NewSignatureVerifier() error = %v", err)
	}
	verifier.now = func() time.Time { return certificate.NotAfter.Add(30*time.Second + time.Nanosecond) }

	if _, err := verifier.Verify(header, body); !errors.Is(err, ErrInvalidMDMSignature) {
		t.Fatalf("Verify() error = %v, want %v", err, ErrInvalidMDMSignature)
	}
}

func TestSignatureVerifierRejectsTamperingAndAmbiguousHeaders(t *testing.T) {
	t.Parallel()

	body := []byte("signed MDM request")
	header, _ := realDetachedSignature(t, body)
	verifier, err := NewSignatureVerifier(time.Minute)
	if err != nil {
		t.Fatalf("NewSignatureVerifier() error = %v", err)
	}
	if _, err := verifier.Verify(header, []byte("different request")); !errors.Is(err, ErrInvalidMDMSignature) {
		t.Fatalf("tampered body error = %v, want %v", err, ErrInvalidMDMSignature)
	}

	request, err := http.NewRequest(http.MethodPut, "https://control.example.test/mdm/v1/checkin", nil)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	request.Header.Add("Mdm-Signature", header)
	request.Header.Add("Mdm-Signature", header)
	if _, err := verifier.VerifyRequest(request, body); !errors.Is(err, ErrInvalidMDMSignature) {
		t.Fatalf("duplicate header error = %v, want %v", err, ErrInvalidMDMSignature)
	}
}

func TestNewSignatureVerifierRejectsNegativeSkew(t *testing.T) {
	t.Parallel()
	if _, err := NewSignatureVerifier(-time.Second); err == nil {
		t.Fatal("NewSignatureVerifier() accepted negative skew")
	}
}

func realDetachedSignature(t *testing.T, body []byte) (string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "MDM test identity"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create signing certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse signing certificate: %v", err)
	}
	signed, err := pkcs7.NewSignedData(body)
	if err != nil {
		t.Fatalf("create signed data: %v", err)
	}
	if err := signed.AddSigner(certificate, key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatalf("add signer: %v", err)
	}
	signed.Detach()
	encoded, err := signed.Finish()
	if err != nil {
		t.Fatalf("finish detached signature: %v", err)
	}
	return base64.StdEncoding.EncodeToString(encoded), certificate
}
