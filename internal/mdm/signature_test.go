package mdm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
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

func TestSignatureVerifierOnlyAttributesAProvenExpiredSigner(t *testing.T) {
	t.Parallel()
	body := []byte("signed MDM request")
	header, certificate := realDetachedSignature(t, body)
	verifier, err := NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	verifier.now = func() time.Time { return certificate.NotAfter.Add(time.Minute) }
	for _, valid := range []bool{false, true} {
		proof := new(checkInProof)
		ctx := context.WithValue(t.Context(), checkInKey{}, proof)
		request := httptest.NewRequestWithContext(ctx, http.MethodPut, CheckInPath, nil)
		request.Header.Set("Mdm-Signature", header)
		content := body
		if !valid {
			content = []byte("different body")
		}
		got, err := verifier.VerifyRequest(request, content)
		if got != nil || !errors.Is(err, ErrInvalidMDMSignature) {
			t.Fatal("invalid request was authorised")
		}
		if valid && (proof.signer == nil || !proof.signer.Equal(certificate) || proof.reason != "certificate") {
			t.Fatal("lost a proven expired signer")
		}
		if !valid && proof.signer != nil {
			t.Fatal("attributed a signature over another body")
		}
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
	return detachedSignatureAt(t, body, time.Now())
}

func detachedSignatureAt(t *testing.T, body []byte, centre time.Time) (string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	now := centre.UTC().Truncate(time.Second)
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

func TestSignatureVerifierSigningOutsideValidity(t *testing.T) {
	t.Parallel()
	body := []byte("signed request")
	verifier, err := NewSignatureVerifier(24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for name, offset := range map[string]time.Duration{"expired": -time.Hour, "future": time.Hour} {
		t.Run(name, func(t *testing.T) {
			header, cert := detachedSignatureAt(t, body, time.Now().Add(offset))
			raw, err := base64.StdEncoding.DecodeString(header)
			if err != nil {
				t.Fatal(err)
			}
			// Corrupt the signature while keeping the certificate, signed attributes and body digest.
			raw[len(raw)-1] ^= 1
			for _, tc := range []struct {
				header string
				body   []byte
				proven bool
			}{
				{base64.StdEncoding.EncodeToString(raw), body, false},
				{header, []byte("changed"), false},
				{header, body, true},
			} {
				proof := new(checkInProof)
				req := httptest.NewRequestWithContext(context.WithValue(t.Context(), checkInKey{}, proof), http.MethodPut, CheckInPath, nil)
				req.Header.Set("Mdm-Signature", tc.header)
				got, err := verifier.VerifyRequest(req, tc.body)
				if got != nil || !errors.Is(err, ErrInvalidMDMSignature) {
					t.Fatal("authorised a request signed outside validity even within server skew")
				}
				if tc.proven {
					if proof.signer == nil || !cert.Equal(proof.signer) || proof.reason != "certificate" {
						t.Fatal("missing proven signer outside validity")
					}
				} else if proof.signer != nil {
					t.Fatal("attributed unverified content")
				}
			}
		})
	}
}
