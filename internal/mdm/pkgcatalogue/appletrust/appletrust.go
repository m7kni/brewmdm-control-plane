// Package appletrust holds Apple's Developer ID trust anchors, built into the
// server so that signed package admission needs no deployment input and never
// fetches a certificate at run time (#1606).
//
// The certificates are Apple's published files from
// https://www.apple.com/certificateauthority/ (Apple Root CA from
// https://www.apple.com/appleca/AppleIncRootCertificate.cer), embedded byte for
// byte. Each is pinned by its SHA-256 fingerprint: a changed file fails Policy
// rather than trusting something else. To add or replace one, download it from
// that page, check its fingerprint against Apple's list of trusted roots
// (support.apple.com, "List of available root certificates") or, for an
// intermediate, that it chains to the pinned root, and update the pin here.
package appletrust

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
)

// PolicyVersion names this trust decision in every revision's verification
// record. Change it whenever an anchor is added, replaced or removed.
const PolicyVersion = "apple-developer-id.v1"

var (
	//go:embed apple-root-ca.cer
	appleRootCA []byte
	//go:embed developer-id-ca.cer
	developerIDCA []byte
	//go:embed developer-id-g2-ca.cer
	developerIDG2CA []byte
)

// Anchor is one embedded certificate and its pinned SHA-256 fingerprint.
type Anchor struct {
	Name        string
	DER         []byte
	Fingerprint string
}

// Root is Apple Root CA, the one trust root of every Developer ID chain. It
// expires on 2035-02-09. The returned DER is owned by the caller.
func Root() Anchor {
	return Anchor{Name: "Apple Root CA", DER: bytes.Clone(appleRootCA), Fingerprint: "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"}
}

// RootCertificate returns the pinned Apple Root CA, not any of the Developer
// ID intermediates. Callers decide where it is trusted.
func RootCertificate() (*x509.Certificate, error) { return parse(Root()) }

// Intermediates are the Developer ID Certification Authorities Apple issues
// Developer ID Installer certificates from: the original (expires 2027-02-01)
// and G2 (expires 2031-09-17). A signed package normally carries its own
// intermediate; these are supplied as well, as macOS supplies them from its
// keychain, and every path must still end at Root.
func Intermediates() []Anchor {
	return []Anchor{
		{Name: "Developer ID Certification Authority", DER: developerIDCA, Fingerprint: "7afc9d01a62f03a2de9637936d4afe68090d2de18d03f29c88cfb0b1ba63587f"},
		{Name: "Developer ID Certification Authority (G2)", DER: developerIDG2CA, Fingerprint: "f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a"},
	}
}

// ErrAnchor means an embedded certificate does not match its pin or does not
// parse. The server then has no usable trust policy.
var ErrAnchor = errors.New("embedded Apple trust anchor does not match its pin")

func parse(anchor Anchor) (*x509.Certificate, error) {
	sum := sha256.Sum256(anchor.DER)
	if hex.EncodeToString(sum[:]) != anchor.Fingerprint {
		return nil, ErrAnchor
	}
	certificate, err := x509.ParseCertificate(anchor.DER)
	if err != nil {
		return nil, ErrAnchor
	}
	return certificate, nil
}

// Policy returns the built-in trust policy with teams as its approved
// publisher teams. Roots and intermediates are fresh pools for each call.
func Policy(teams map[string]bool) (flatpkg.TrustPolicy, error) {
	root, err := RootCertificate()
	if err != nil {
		return flatpkg.TrustPolicy{}, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	for _, anchor := range Intermediates() {
		certificate, err := parse(anchor)
		if err != nil {
			return flatpkg.TrustPolicy{}, err
		}
		intermediates.AddCert(certificate)
	}
	return flatpkg.TrustPolicy{Version: PolicyVersion, Roots: roots, Intermediates: intermediates, Teams: teams}, nil
}
