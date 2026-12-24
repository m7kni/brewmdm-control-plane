package enrolissuer

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
)

// Input is one Owner save. Challenge may be blank, which keeps the stored one.
type Input struct {
	DisplayName       string
	URL               string
	CAIdentifier      string
	Challenge         string
	CACertificatesPEM string
}

func printable(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validDisplayName(value string, limits adminapi.EnrolmentIssuerLimits) bool {
	return value != "" && value == strings.TrimSpace(value) && printable(value) && uint64(utf8.RuneCountInString(value)) <= limits.DisplayNameCharacters // #nosec G115 -- a rune count is never negative.
}

// parseConnectionURL admits an absolute http or https URL with no user
// information, query or fragment: the SCEP operation is BrewMDM's to add. A
// private address and plain http are both allowed, because a CA normally sits
// inside the operator's network and SCEP protects its own messages.
func parseConnectionURL(value string, limits adminapi.EnrolmentIssuerLimits, ownOrigins []string, allowLoopback bool) (*url.URL, bool) {
	if value == "" || uint64(len(value)) > limits.URLBytes || !printable(value) || strings.ContainsAny(value, " \\") {
		return nil, false
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Opaque != "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "" || parsed.Hostname() == "" {
		return nil, false
	}
	host := strings.ToLower(parsed.Hostname())
	if address, err := netip.ParseAddr(host); err == nil && guarded(address, allowLoopback) {
		return nil, false
	}
	// BrewMDM never enrols against itself.
	for _, origin := range ownOrigins {
		own, err := url.Parse(origin)
		if err == nil && own.Hostname() != "" && strings.EqualFold(own.Hostname(), host) {
			return nil, false
		}
	}
	return parsed, true
}

func validCAIdentifier(value string, limits adminapi.EnrolmentIssuerLimits) bool {
	return uint64(len(value)) <= limits.CAIdentifierBytes && printable(value)
}

func validChallenge(value string, limits adminapi.EnrolmentIssuerLimits) bool {
	return value != "" && uint64(len(value)) <= limits.ChallengeBytes && printable(value)
}

// trust is the uploaded chain of one issuer: the anchor every certificate
// from its CA must chain to, and the intermediates that may link them.
type trust struct {
	anchor        *x509.Certificate
	intermediates []*x509.Certificate
	notAfter      time.Time
}

// certificateArmour is how a PEM certificate block opens. The decoder skips
// text before a block; an upload may not carry any.
var certificateArmour = append(bytes.Repeat([]byte{'-'}, 5), "BEGIN CERTIFICATE"...)

func selfSigned(certificate *x509.Certificate) bool {
	return bytes.Equal(certificate.RawSubject, certificate.RawIssuer) && certificate.CheckSignatureFrom(certificate) == nil
}

// parseChain reads the uploaded PEM: exactly one self-signed root, then any
// intermediates, each a CA certificate that is valid now and chains to that
// root. Anything else in the text refuses the upload.
func parseChain(text string, limits adminapi.EnrolmentIssuerLimits, now time.Time) (trust, error) {
	var certificates []*x509.Certificate
	rest := bytes.TrimSpace([]byte(text))
	for len(rest) != 0 {
		block, remaining := pem.Decode(rest)
		if block == nil || !bytes.HasPrefix(rest, certificateArmour) || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			uint64(len(certificates)) >= limits.ChainCertificates || uint64(len(block.Bytes)) > limits.CertificateBytes {
			return trust{}, invalid("caCertificatesPem")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return trust{}, invalid("caCertificatesPem")
		}
		if !suppliedkey.Supported(certificate.PublicKey) {
			return trust{}, &InvalidError{Parameter: "caCertificatesPem.publicKey", UnsupportedKeyAt: len(certificates) + 1}
		}
		certificates = append(certificates, certificate)
		rest = bytes.TrimSpace(remaining)
	}
	chain, ok := newTrust(certificates, now)
	if !ok {
		return trust{}, invalid("caCertificatesPem")
	}
	return chain, nil
}

func newTrust(certificates []*x509.Certificate, now time.Time) (trust, bool) {
	var out trust
	for index, certificate := range certificates {
		if !certificate.IsCA || !certificate.BasicConstraintsValid || now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
			return trust{}, false
		}
		for _, earlier := range certificates[:index] {
			if bytes.Equal(earlier.Raw, certificate.Raw) {
				return trust{}, false
			}
		}
		if out.notAfter.IsZero() || certificate.NotAfter.Before(out.notAfter) {
			out.notAfter = certificate.NotAfter
		}
		if !selfSigned(certificate) {
			out.intermediates = append(out.intermediates, certificate)
			continue
		}
		if out.anchor != nil {
			return trust{}, false
		}
		out.anchor = certificate
	}
	if out.anchor == nil {
		return trust{}, false
	}
	for _, intermediate := range out.intermediates {
		if !out.chains(intermediate, nil, now) {
			return trust{}, false
		}
	}
	return out, true
}

// storedTrust rebuilds the trust of a stored issuer. It is not re-validated
// against the clock: an expired chain fails each certificate check instead.
func storedTrust(issuer Issuer) (trust, error) {
	anchor, err := x509.ParseCertificate(issuer.TrustAnchor)
	if err != nil {
		return trust{}, errors.New("stored enrolment issuer trust anchor is malformed")
	}
	out := trust{anchor: anchor, notAfter: issuer.TrustNotAfter}
	for _, raw := range issuer.Intermediates {
		intermediate, err := x509.ParseCertificate(raw)
		if err != nil {
			return trust{}, errors.New("stored enrolment issuer intermediate is malformed")
		}
		out.intermediates = append(out.intermediates, intermediate)
	}
	return out, nil
}

// chains reports whether certificate chains to the anchor at the given time,
// through the uploaded intermediates and any extra candidates. Extra
// candidates are links only: nothing but the anchor is ever a root.
func (t trust) chains(certificate *x509.Certificate, extra []*x509.Certificate, at time.Time) bool {
	if t.anchor == nil || certificate == nil {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(t.anchor)
	links := x509.NewCertPool()
	for _, intermediate := range t.intermediates {
		links.AddCert(intermediate)
	}
	for _, candidate := range extra {
		if candidate != nil && candidate != certificate {
			links.AddCert(candidate)
		}
	}
	_, err := certificate.Verify(x509.VerifyOptions{Roots: roots, Intermediates: links, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}
