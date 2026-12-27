package ade

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// OnboardingKeyCustodyReference is the closed public coordinate namespace, not
// a private-key export or a locator for any external secret store.
const OnboardingKeyCustodyReference = "postgres:mdm-ade-onboarding-key" // #nosec G101 -- public namespace only.

type onboardingKeyPayload struct {
	Version           int       `json:"version"`
	KeyID             string    `json:"key_id"`
	InstanceID        string    `json:"instance_id"`
	CreatedAt         time.Time `json:"created_at"`
	PrivateKey        []byte    `json:"private_key"`
	CertificateDER    []byte    `json:"certificate_der"`
	CertificateDigest string    `json:"certificate_digest"`
	PublicKeyDER      []byte    `json:"public_key_der"`
	PublicKeyDigest   string    `json:"public_key_digest"`
	Algorithm         string    `json:"algorithm"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
}

func (onboardingKeyPayload) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE key custody redacted]")
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func validDigest(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s
}

func generateOnboardingKey(instance, id string, now time.Time) (onboardingKeyPayload, error) {
	if !canonicalid.Valid(instance) || !canonicalid.Valid(id) || !utcInstant(now) {
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil || serial.Sign() == 0 {
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	// DER times are integral seconds. No backdating: ceil the current instant.
	from := now.Truncate(time.Second)
	if from.Before(now) {
		from = from.Add(time.Second)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "BrewMDM ADE token encryption"}, NotBefore: from, NotAfter: from.AddDate(3, 0, 0), SignatureAlgorithm: x509.SHA256WithRSA, KeyUsage: x509.KeyUsageKeyEncipherment, BasicConstraintsValid: true, IsCA: false}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		clear(private)
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	return onboardingKeyPayload{1, id, instance, now, private, der, digest(der), public, digest(public), "RSA-2048", from, template.NotAfter}, nil
}

// Opens only this retained key; never trials historical keys. Certificate expiry
// affects portal recommendation, not mathematical decryption or history checks.
func authenticateOnboardingKey(raw []byte, instance, id string) (onboardingKeyPayload, *rsa.PrivateKey, *x509.Certificate, error) {
	var payload onboardingKeyPayload
	fail := func() (onboardingKeyPayload, *rsa.PrivateKey, *x509.Certificate, error) {
		clear(payload.PrivateKey)
		return onboardingKeyPayload{}, nil, nil, ErrCustodyUnavailable
	}
	limits, err := OnboardingLimitsV1()
	if err != nil {
		return fail()
	}
	if !requiredOnboardingFields(raw, "version", "key_id", "instance_id", "created_at", "private_key", "certificate_der", "certificate_digest", "public_key_der", "public_key_digest", "algorithm", "not_before", "not_after") || strictOnboardingJSON(raw, &payload) != nil || payload.Version != 1 || payload.KeyID != id || payload.InstanceID != instance || !canonicalid.Valid(id) || !canonicalid.Valid(instance) || !utcInstant(payload.CreatedAt) || payload.Algorithm != "RSA-2048" || len(payload.CertificateDER) == 0 || len(payload.CertificateDER) > limits.CertificateBytes || digest(payload.CertificateDER) != payload.CertificateDigest || digest(payload.PublicKeyDER) != payload.PublicKeyDigest {
		return fail()
	}
	parsed, err := x509.ParsePKCS8PrivateKey(payload.PrivateKey)
	if err != nil {
		return fail()
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 2048 || key.E != 65537 || key.Validate() != nil {
		return fail()
	}
	cert, err := x509.ParseCertificate(payload.CertificateDER)
	if err != nil {
		return fail()
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil || !bytes.Equal(public, payload.PublicKeyDER) || !bytes.Equal(cert.RawSubjectPublicKeyInfo, payload.PublicKeyDER) || !bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil || cert.Version != 3 || cert.SignatureAlgorithm != x509.SHA256WithRSA || cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage != x509.KeyUsageKeyEncipherment || cert.Subject.CommonName != "BrewMDM ADE token encryption" || len(cert.Subject.Names) != 1 || !cert.Subject.Names[0].Type.Equal([]int{2, 5, 4, 3}) || len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 || len(cert.URIs) != 0 || len(cert.ExtKeyUsage) != 0 || len(cert.UnhandledCriticalExtensions) != 0 || cert.SerialNumber.Sign() <= 0 || !cert.NotBefore.Equal(payload.NotBefore) || !cert.NotAfter.Equal(payload.NotAfter) || !payload.NotAfter.Equal(payload.NotBefore.AddDate(3, 0, 0)) || payload.NotBefore.Before(payload.CreatedAt) || payload.NotBefore.Sub(payload.CreatedAt) >= time.Second {
		return fail()
	}
	return payload, key, cert, nil
}
func publicCertificate(payload onboardingKeyPayload) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: payload.CertificateDER}))
}
