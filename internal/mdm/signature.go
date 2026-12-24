package mdm

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/micromdm/nanomdm/cryptoutil"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
)

var ErrInvalidMDMSignature = errors.New("invalid Mdm-Signature")

// SignatureVerifier verifies the detached CMS signature and then bounds the
// signing certificate validity check against the server clock.
type SignatureVerifier struct {
	maxSkew time.Duration
	now     func() time.Time
}

func NewSignatureVerifier(maxSkew time.Duration) (*SignatureVerifier, error) {
	if maxSkew < 0 {
		return nil, errors.New("signature skew must not be negative")
	}
	return &SignatureVerifier{maxSkew: maxSkew, now: time.Now}, nil
}

// VerifyRequest requires exactly one Mdm-Signature header. It returns errors
// to the protocol handler, which must map authentication failure to HTTP 400.
func (verifier *SignatureVerifier) VerifyRequest(request *http.Request, body []byte) (*x509.Certificate, error) {
	if verifier == nil || request == nil {
		return nil, ErrInvalidMDMSignature
	}
	values := request.Header.Values("Mdm-Signature")
	if len(values) != 1 || values[0] == "" {
		return nil, ErrInvalidMDMSignature
	}
	return verifier.Verify(values[0], body)
}

// Verify authenticates a detached CMS signature and accepts a signer
// certificate only within its validity window plus the configured clock skew.
func (verifier *SignatureVerifier) Verify(header string, body []byte) (*x509.Certificate, error) {
	if verifier == nil || verifier.now == nil || verifier.maxSkew < 0 || header == "" {
		return nil, ErrInvalidMDMSignature
	}
	// The sender chose the signer's key, so look at it before using it.
	message, err := base64.StdEncoding.DecodeString(header)
	if err != nil || suppliedkey.CheckSigned(message) != nil {
		return nil, ErrInvalidMDMSignature
	}
	certificate, err := cryptoutil.VerifyMdmSignature(header, body)
	if err != nil || certificate == nil {
		return nil, ErrInvalidMDMSignature
	}
	if !certificate.NotAfter.After(certificate.NotBefore) {
		return nil, ErrInvalidMDMSignature
	}
	now := verifier.now().UTC()
	if now.Add(verifier.maxSkew).Before(certificate.NotBefore) || now.Add(-verifier.maxSkew).After(certificate.NotAfter) {
		return nil, ErrInvalidMDMSignature
	}
	return certificate, nil
}
