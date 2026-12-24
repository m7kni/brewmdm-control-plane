package mdm

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/micromdm/nanomdm/cryptoutil"
	"github.com/smallstep/pkcs7"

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
	return verifier.verify(values[0], body, checkInObservation(request))
}

// Verify authenticates a detached CMS signature and accepts a signer
// certificate only within its validity window plus the configured clock skew.
func (verifier *SignatureVerifier) Verify(header string, body []byte) (*x509.Certificate, error) {
	return verifier.verify(header, body, nil)
}

func (verifier *SignatureVerifier) verify(header string, body []byte, proof *checkInProof) (*x509.Certificate, error) {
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
		var outside *pkcs7.SigningTimeNotValidError
		if proof != nil && errors.As(err, &outside) {
			proof.signer = verifyRefusedSigner(message, body, outside.SigningTime)
			proof.reason = "certificate"
		}
		return nil, ErrInvalidMDMSignature
	}
	// Only a verified signature proves possession. An expired leaf can
	// identify the failed check-in, but must never authorise it.
	if proof != nil {
		proof.signer, proof.reason = certificate, "certificate"
	}
	if !certificate.NotAfter.After(certificate.NotBefore) {
		return nil, ErrInvalidMDMSignature
	}
	now := verifier.now().UTC()
	if now.Add(verifier.maxSkew).Before(certificate.NotBefore) || now.Add(-verifier.maxSkew).After(certificate.NotAfter) {
		return nil, ErrInvalidMDMSignature
	}
	if proof != nil {
		proof.reason = "request"
	}
	return certificate, nil
}

// The library checks signing time before checking the signature. For health
// evidence only, let it verify the original attributes and body against the
// sole signer's key at that time. Never return this proof for authorisation.
func verifyRefusedSigner(message, body []byte, signingTime time.Time) *x509.Certificate {
	signed, err := suppliedkey.Parse(message)
	if err != nil {
		return nil
	}
	leaf := signed.GetOnlySigner()
	if leaf == nil {
		return nil
	}
	verificationLeaf := *leaf
	verificationLeaf.NotBefore, verificationLeaf.NotAfter = signingTime, signingTime
	signed.Certificates = []*x509.Certificate{&verificationLeaf}
	signed.Content = body
	if signed.Verify() != nil {
		return nil
	}
	return leaf
}
