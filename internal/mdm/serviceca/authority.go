// Package serviceca is the certificate engine of the built-in service
// certificate authority (#2948): the online issuing CA that signs Wi-Fi, VPN
// and other service identities for enrolled devices, separate from the MDM
// enrolment identity CA.
//
// It holds no key custody, storage, transport or device binding of its own.
// The caller supplies the issuing certificate, its public root and a signer
// for the issuing key; the root key stays offline and never reaches this
// package. The caller also decides what a request may carry: the subject,
// subject alternative names, usages and lifetime it authorised for one
// enrolled device. The device's certificate signing request supplies only the
// public key and proof that the device holds the private key.
package serviceca

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"
)

// Errors never carry a requested or configured value.
var (
	ErrHierarchy = errors.New("service CA hierarchy invalid")
	ErrRequest   = errors.New("service certificate request refused")
)

// Authority is one issuing CA under an offline root.
type Authority struct {
	// Issuer is the online issuing CA certificate. Its key signs leaves, CRLs
	// and SCEP replies and decrypts SCEP request envelopes.
	Issuer *x509.Certificate
	// Root is the public, self-signed root that issued Issuer. Relying
	// parties such as RADIUS servers and devices trust it.
	Root *x509.Certificate
	// Signer holds the issuing key. It is never the root key.
	Signer crypto.Signer
}

// issuerUsage is what the issuing CA certificate must permit: signing
// certificates and CRLs, and the SCEP transport usages RFC 8894 section 2.1.2
// requires of a CA that signs replies and decrypts request envelopes (Apple
// refuses GetCACert without an encryption-capable certificate, as the
// enrolment CA documents in docs/mdm-scep-bootstrap.md).
const issuerUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment

// Validate checks the hierarchy at now. The issuing key must be RSA because
// SCEP envelopes use RSA key transport; minimumRSABits comes from the service
// certificate limits.
func (authority Authority) Validate(now time.Time, minimumRSABits int) error {
	root, issuer := authority.Root, authority.Issuer
	if root == nil || issuer == nil || authority.Signer == nil || minimumRSABits <= 0 {
		return ErrHierarchy
	}
	key, ok := issuer.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < minimumRSABits || !key.Equal(authority.Signer.Public()) {
		return ErrHierarchy
	}
	if root.Equal(issuer) || !root.IsCA || !root.BasicConstraintsValid || root.CheckSignatureFrom(root) != nil {
		return ErrHierarchy
	}
	// Verifying the issuing CA alone does not count it against the root path
	// length, so require the root to permit one subordinate CA explicitly.
	if root.MaxPathLenZero || root.MaxPathLen < 1 {
		return ErrHierarchy
	}
	if !issuer.IsCA || !issuer.BasicConstraintsValid || !issuer.MaxPathLenZero || issuer.KeyUsage&issuerUsage != issuerUsage || len(issuer.SubjectKeyId) == 0 {
		return ErrHierarchy
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := issuer.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return ErrHierarchy
	}
	return nil
}

// ChainPEM is the public chain a relying party installs: the issuing CA, then
// the root. It carries no key.
func (authority Authority) ChainPEM() []byte {
	if authority.Issuer == nil || authority.Root == nil {
		return nil
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Issuer.Raw})
	return append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Root.Raw})...)
}
