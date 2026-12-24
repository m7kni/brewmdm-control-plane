package onboarding

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidCertificate = errors.New("push certificate is invalid")
	ErrTopicChanged       = errors.New("push certificate topic cannot change")
)

// CertificateFacts is the safe metadata persisted for an accepted certificate.
type CertificateFacts struct {
	DER       []byte
	Topic     string
	ExpiresAt time.Time
}

// ParsePushCertificate accepts exactly one PEM or DER certificate and checks
// the ceremony properties that do not require the vendor certificate chain.
func ParsePushCertificate(input []byte, publicKey crypto.PublicKey, now time.Time) (CertificateFacts, error) {
	der, ok := singleCertificateDER(input)
	if !ok || publicKey == nil || now.IsZero() {
		return CertificateFacts{}, ErrInvalidCertificate
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil || now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) || !containsClientAuth(certificate.ExtKeyUsage) || !publicKeysEqual(certificate.PublicKey, publicKey) {
		return CertificateFacts{}, ErrInvalidCertificate
	}
	topic, ok := subjectUID(certificate)
	if !ok || !strings.HasPrefix(topic, "com.apple.mgmt.") {
		return CertificateFacts{}, ErrInvalidCertificate
	}
	return CertificateFacts{DER: der, Topic: topic, ExpiresAt: certificate.NotAfter.UTC()}, nil
}

func singleCertificateDER(input []byte) ([]byte, bool) {
	if block, rest := pem.Decode(input); block != nil {
		if block.Type != "CERTIFICATE" || len(rest) != 0 || len(block.Bytes) == 0 {
			return nil, false
		}
		return block.Bytes, true
	}
	if len(input) == 0 || bytes.Contains(input, []byte("-----BEGIN")) {
		return nil, false
	}
	return input, true
}

func containsClientAuth(values []x509.ExtKeyUsage) bool {
	for _, value := range values {
		if value == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

func publicKeysEqual(left, right crypto.PublicKey) bool {
	leftDER, leftErr := x509.MarshalPKIXPublicKey(left)
	rightDER, rightErr := x509.MarshalPKIXPublicKey(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftDER, rightDER)
}

func subjectUID(certificate *x509.Certificate) (string, bool) {
	const uidOID = "0.9.2342.19200300.100.1.1"
	var uid string
	for _, name := range certificate.Subject.Names {
		if name.Type.String() != uidOID {
			continue
		}
		value, ok := name.Value.(string)
		if !ok || value == "" || uid != "" {
			return "", false
		}
		uid = value
	}
	return uid, uid != ""
}
