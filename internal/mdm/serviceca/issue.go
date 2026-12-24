package serviceca

import (
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"net/url"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
)

var (
	// oidSubjectAltName is the RFC 5280 subjectAltName extension.
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	// oidUserPrincipalName is the Microsoft UPN otherName that Apple's SCEP
	// NTPrincipalName key requests and directory-backed RADIUS servers map.
	oidUserPrincipalName = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	// oidClientAuth is TLS client authentication, the usage EAP-TLS and
	// certificate IKEv2 need.
	oidClientAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
)

// SubjectAltName is the alternative names the caller authorised, one of each
// Apple SCEP SubjectAltName kind at most.
type SubjectAltName struct {
	DNSName                   string
	RFC822Name                string
	UniformResourceIdentifier string
	NTPrincipalName           string
}

// Request is one authorised issuance.
type Request struct {
	// CSR is the device's DER PKCS#10 request. Only its public key and
	// signature are used.
	CSR []byte
	// Subject and SubjectAltName are what the caller rendered for this
	// device, not what the CSR asks for.
	Subject        pkix.Name
	SubjectAltName SubjectAltName
	// KeyUsage is the leaf key usage; it may not include certificate or CRL
	// signing.
	KeyUsage x509.KeyUsage
	// ExtKeyUsages are dotted OIDs as configured; none issues TLS client
	// authentication.
	ExtKeyUsages []asn1.ObjectIdentifier
	// Validity is the configured lifetime. The certificate is valid only
	// within the validity periods of both the issuing CA and its root.
	Validity time.Duration
	// Backdate moves not-before into the past to absorb device clock skew.
	Backdate time.Duration
	// MinimumRSABits bounds an RSA leaf key, from the service certificate
	// limits. Elliptic-curve keys must be P-256, P-384 or P-521.
	MinimumRSABits int
	// CRLURL and IssuerURL are the absolute http or https URLs where relying
	// parties fetch the CRL and the issuing CA certificate.
	CRLURL    string
	IssuerURL string
	Now       time.Time
}

// Issued is one signed leaf.
type Issued struct {
	DER         []byte
	Certificate *x509.Certificate
}

// Issue signs the leaf the request authorises. It refuses a CSR whose
// signature does not verify, a weak or unsupported key, a usage that would
// make the leaf a CA, and a lifetime that ends before it starts.
func (authority Authority) Issue(random io.Reader, request Request) (Issued, error) {
	if err := authority.Validate(request.Now, request.MinimumRSABits); err != nil {
		return Issued{}, err
	}
	csr, err := x509.ParseCertificateRequest(request.CSR)
	if err != nil || !acceptedKey(csr.PublicKey, request.MinimumRSABits) || csr.CheckSignature() != nil {
		return Issued{}, ErrRequest
	}
	if request.KeyUsage == 0 || request.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 || request.Validity <= 0 || request.Backdate < 0 {
		return Issued{}, ErrRequest
	}
	if !distributionURL(request.CRLURL) || !distributionURL(request.IssuerURL) {
		return Issued{}, ErrRequest
	}
	notBefore := request.Now.Add(-request.Backdate).UTC().Truncate(time.Second)
	notAfter := request.Now.Add(request.Validity).UTC().Truncate(time.Second)
	// Backdating cannot compensate for a chain that was not valid yet.
	// Likewise, renewal uses the signed expiry, so stop at the first CA
	// expiry even when the issuing certificate outlives its root.
	for _, ca := range []*x509.Certificate{authority.Issuer, authority.Root} {
		if notBefore.Before(ca.NotBefore) {
			notBefore = ca.NotBefore
		}
		if notAfter.After(ca.NotAfter) {
			notAfter = ca.NotAfter
		}
	}
	if !notAfter.After(request.Now) {
		return Issued{}, ErrRequest
	}
	usages := request.ExtKeyUsages
	if len(usages) == 0 {
		usages = []asn1.ObjectIdentifier{oidClientAuth}
	}
	template := &x509.Certificate{
		Subject:               request.Subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              request.KeyUsage,
		UnknownExtKeyUsage:    usages,
		BasicConstraintsValid: true,
		CRLDistributionPoints: []string{request.CRLURL},
		IssuingCertificateURL: []string{request.IssuerURL},
	}
	names, err := marshalSubjectAltName(request.SubjectAltName)
	if err != nil {
		return Issued{}, ErrRequest
	}
	if names != nil {
		// RFC 5280 makes subjectAltName critical when the subject is empty.
		template.ExtraExtensions = []pkix.Extension{{Id: oidSubjectAltName, Critical: len(request.Subject.ToRDNSequence()) == 0, Value: names}}
	} else if len(request.Subject.ToRDNSequence()) == 0 {
		return Issued{}, ErrRequest
	}
	der, err := x509.CreateCertificate(random, template, authority.Issuer, csr.PublicKey, authority.Signer)
	if err != nil {
		return Issued{}, ErrRequest
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return Issued{}, ErrRequest
	}
	return Issued{DER: der, Certificate: certificate}, nil
}

func acceptedKey(key any, minimumRSABits int) bool {
	if !suppliedkey.Supported(key) {
		return false
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	return !ok || minimumRSABits > 0 && rsaKey.N.BitLen() >= minimumRSABits
}

func distributionURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil && parsed.Fragment == ""
}

// marshalSubjectAltName encodes the names itself because the standard library
// cannot write the UPN otherName. It returns nil when there are no names.
func marshalSubjectAltName(alt SubjectAltName) ([]byte, error) {
	var names []asn1.RawValue
	if alt.NTPrincipalName != "" {
		value, err := asn1.MarshalWithParams(alt.NTPrincipalName, "utf8")
		if err != nil {
			return nil, err
		}
		otherName, err := asn1.Marshal(struct {
			TypeID asn1.ObjectIdentifier
			Value  asn1.RawValue
		}{oidUserPrincipalName, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value}})
		if err != nil {
			return nil, err
		}
		var sequence asn1.RawValue
		if _, err := asn1.Unmarshal(otherName, &sequence); err != nil {
			return nil, err
		}
		names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sequence.Bytes})
	}
	for _, name := range []struct {
		tag   int
		value string
	}{{1, alt.RFC822Name}, {2, alt.DNSName}, {6, alt.UniformResourceIdentifier}} {
		if name.value == "" {
			continue
		}
		if !ia5(name.value) {
			return nil, ErrRequest
		}
		names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: name.tag, Bytes: []byte(name.value)})
	}
	if len(names) == 0 {
		return nil, nil
	}
	return asn1.Marshal(names)
}

// ia5 reports whether value is printable ASCII, the IA5String subset a DNS
// name, email address or URI may use here.
func ia5(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}
