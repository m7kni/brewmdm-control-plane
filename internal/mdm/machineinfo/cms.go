package machineinfo

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidSHA1          = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA1WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidRSA           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
)

type signedDocument struct {
	wireDigest                 [32]byte
	content, signed, signature []byte
	signer                     *x509.Certificate
	certificates               []*x509.Certificate
	hash                       crypto.Hash
}

func (d *signedDocument) verifySignature() error {
	return verifyDigestSignature(d.signer, d.hash, d.signed, d.signature)
}

func parseAlgorithm(v asn1.RawValue) (asn1.ObjectIdentifier, []asn1.RawValue, error) {
	if !tag(v, 0, 16, true) {
		return nil, nil, ErrInvalidDocument
	}
	c, e := children(v)
	if e != nil || len(c) < 1 || len(c) > 2 {
		return nil, nil, ErrInvalidDocument
	}
	o, e := oid(c[0])
	return o, c[1:], e
}
func nullOrAbsent(p []asn1.RawValue) bool {
	return len(p) == 0 || (len(p) == 1 && tag(p[0], 0, 5, false) && len(p[0].Bytes) == 0)
}
func digestAlgorithm(v asn1.RawValue) (crypto.Hash, error) {
	o, p, e := parseAlgorithm(v)
	if e != nil {
		return 0, e
	}
	if !nullOrAbsent(p) {
		return 0, ErrUnsupported
	}
	switch {
	case o.Equal(oidSHA1):
		// Only Apple's legacy iPhone identity; Verify then requires the pinned legacy chain.
		return crypto.SHA1, nil
	case o.Equal(oidSHA256):
		return crypto.SHA256, nil
	case o.Equal(oidSHA384):
		return crypto.SHA384, nil
	case o.Equal(oidSHA512):
		return crypto.SHA512, nil
	}
	return 0, ErrUnsupported
}
func signatureAlgorithm(v asn1.RawValue, h crypto.Hash, key any) error {
	o, p, e := parseAlgorithm(v)
	if e != nil {
		return e
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if h == crypto.SHA1 {
			// Legacy Apple iPhone signer only; the chain is checked separately.
			if legacyKey(k) && nullOrAbsent(p) && (o.Equal(oidRSA) || o.Equal(oidSHA1WithRSA)) {
				return nil
			}
			return ErrUnsupported
		}
		if !supportedKey(k) || !nullOrAbsent(p) {
			return ErrUnsupported
		}
		suffix := 0
		switch h {
		case crypto.SHA256:
			suffix = 11
		case crypto.SHA384:
			suffix = 12
		case crypto.SHA512:
			suffix = 13
		}
		if o.Equal(oidRSA) || o.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, suffix}) {
			return nil
		}
	case *ecdsa.PublicKey:
		if len(p) != 0 {
			return ErrUnsupported
		}
		suffix := 0
		switch {
		case k.Curve == elliptic.P256() && h == crypto.SHA256:
			suffix = 2
		case k.Curve == elliptic.P384() && h == crypto.SHA384:
			suffix = 3
		case k.Curve == elliptic.P521() && h == crypto.SHA512:
			suffix = 4
		}
		if suffix != 0 && o.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, suffix}) {
			return nil
		}
	}
	return ErrUnsupported
}

// X.509's signature enum alone ignores some illegal algorithm parameters.
// Qualify both AlgorithmIdentifiers of every issued link, not the pinned root's
// legacy self-signature. x509.Verify remains responsible for path cryptography.
func issuedParameters(cert *x509.Certificate, issuer any) bool {
	var h crypto.Hash
	switch cert.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.ECDSAWithSHA256:
		h = crypto.SHA256
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384:
		h = crypto.SHA384
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512:
		h = crypto.SHA512
	default:
		return false
	}
	var top asn1.RawValue
	rest, e := asn1.Unmarshal(cert.Raw, &top)
	if e != nil || len(rest) != 0 {
		return false
	}
	outer, e := children(top)
	if e != nil || len(outer) != 3 {
		return false
	}
	tbs, e := children(outer[0])
	if e != nil || len(tbs) < 2 {
		return false
	}
	index := 1
	if tag(tbs[0], 2, 0, true) {
		index = 2
	}
	if len(tbs) <= index {
		return false
	}
	if !bytes.Equal(tbs[index].FullBytes, outer[1].FullBytes) {
		return false
	}
	return signatureAlgorithm(outer[1], h, issuer) == nil
}

func parseCMS(raw []byte, b budgets) (*signedDocument, error) {
	var top asn1.RawValue
	rest, e := asn1.Unmarshal(raw, &top)
	if e != nil || len(rest) != 0 || !tag(top, 0, 16, true) {
		return nil, ErrInvalidDocument
	}
	ci, e := children(top)
	if e != nil || len(ci) != 2 || !isOID(ci[0], oidSignedData) || !tag(ci[1], 2, 0, true) {
		return nil, ErrUnsupported
	}
	wrapper, e := children(ci[1])
	if e != nil || len(wrapper) != 1 || !tag(wrapper[0], 0, 16, true) {
		return nil, ErrInvalidDocument
	}
	sd, e := children(wrapper[0])
	if e != nil || len(sd) != 5 || !versionOne(sd[0]) || !tag(sd[1], 0, 17, true) || !tag(sd[2], 0, 16, true) || !tag(sd[3], 2, 0, true) || !tag(sd[4], 0, 17, true) {
		return nil, ErrUnsupported
	}
	algorithms, e := children(sd[1])
	if e != nil || len(algorithms) != 1 {
		return nil, ErrUnsupported
	}
	h, e := digestAlgorithm(algorithms[0])
	if e != nil {
		return nil, refusedAs(obs.CauseADEEnrolMachineInfoAlgorithm, e)
	}
	content, e := children(sd[2])
	if e != nil || len(content) != 2 || !isOID(content[0], oidData) || !tag(content[1], 2, 0, true) {
		return nil, ErrUnsupported
	}
	attached, e := children(content[1])
	if e != nil || len(attached) != 1 || !tag(attached[0], 0, 4, false) {
		return nil, ErrUnsupported
	}
	if len(attached[0].Bytes) > b.PlistBytes {
		return nil, errBudget()
	}
	doc := &signedDocument{content: attached[0].Bytes, hash: h}
	certs, e := children(sd[3])
	if e != nil || len(certs) == 0 || !ordered(certs) {
		return nil, ErrInvalidDocument
	}
	if len(certs) > b.Certificates {
		return nil, errBudget()
	}
	seenCerts := map[string]bool{}
	for _, rawCert := range certs {
		if !tag(rawCert, 0, 16, true) {
			return nil, ErrUnsupported
		}
		if len(rawCert.FullBytes) > b.CertificateBytes {
			return nil, errBudget()
		}
		if seenCerts[string(rawCert.FullBytes)] {
			return nil, ErrInvalidDocument
		}
		seenCerts[string(rawCert.FullBytes)] = true
		cert, e := x509.ParseCertificate(rawCert.FullBytes)
		if e != nil {
			return nil, ErrInvalidDocument
		}
		doc.certificates = append(doc.certificates, cert)
	}
	signers, e := children(sd[4])
	if e != nil || len(signers) != 1 || !tag(signers[0], 0, 16, true) {
		return nil, ErrUnsupported
	}
	si, e := children(signers[0])
	// RFC 5652 5.3: signedAttrs [0] is optional. Six elements carry them; five
	// (version, sid, digestAlgorithm, signatureAlgorithm, signature) do not.
	// unsignedAttrs [1] is never admitted: a sixth element with no [0] fails the
	// shape checks below.
	if e != nil || (len(si) != 5 && len(si) != 6) || !versionOne(si[0]) || !tag(si[1], 0, 16, true) {
		return nil, ErrUnsupported
	}
	signedAttrs := len(si) == 6
	sigAlg, sigValue := 3, 4
	if signedAttrs {
		sigAlg, sigValue = 4, 5
		if !tag(si[3], 2, 0, true) {
			return nil, ErrUnsupported
		}
	}
	if !tag(si[sigAlg], 0, 16, true) || !tag(si[sigValue], 0, 4, false) {
		return nil, ErrUnsupported
	}
	sid, e := children(si[1])
	if e != nil || len(sid) != 2 || !tag(sid[0], 0, 16, true) {
		return nil, ErrInvalidDocument
	}
	var serial *big.Int
	rest, e = asn1.Unmarshal(sid[1].FullBytes, &serial)
	if e != nil || len(rest) != 0 || serial == nil || serial.Sign() <= 0 {
		return nil, ErrInvalidDocument
	}
	for _, cert := range doc.certificates {
		if cert.SerialNumber.Cmp(serial) == 0 && bytes.Equal(cert.RawIssuer, sid[0].FullBytes) {
			if doc.signer != nil {
				return nil, ErrInvalidSignature
			}
			doc.signer = cert
		}
	}
	if doc.signer == nil {
		return nil, ErrInvalidSignature
	}
	sh, e := digestAlgorithm(si[2])
	if e != nil {
		return nil, refusedAs(obs.CauseADEEnrolMachineInfoAlgorithm, e)
	}
	if sh != h {
		return nil, refusedAs(obs.CauseADEEnrolMachineInfoAlgorithm, ErrInvalidSignature)
	}
	if e = signatureAlgorithm(si[sigAlg], h, doc.signer.PublicKey); e != nil {
		return nil, refusedAs(obs.CauseADEEnrolMachineInfoAlgorithm, e)
	}
	if signedAttrs {
		if e = doc.attributes(si[3], b); e != nil {
			return nil, e
		}
	} else {
		// RFC 5652 5.4: without signed attributes the signature is over the
		// eContent octets themselves.
		doc.signed = doc.content
	}
	doc.signature = si[sigValue].Bytes
	return doc, nil
}
func (d *signedDocument) attributes(v asn1.RawValue, b budgets) error {
	attrs, e := children(v)
	if e != nil || !ordered(attrs) {
		return ErrInvalidDocument
	}
	if len(attrs) > b.SignedAttributes {
		return errBudget()
	}
	seen := map[string]bool{}
	foundType, foundDigest := false, false
	for _, a := range attrs {
		if !tag(a, 0, 16, true) {
			return ErrInvalidDocument
		}
		pair, e := children(a)
		if e != nil || len(pair) != 2 || !tag(pair[1], 0, 17, true) {
			return ErrInvalidDocument
		}
		o, e := oid(pair[0])
		if e != nil || seen[o.String()] {
			return ErrInvalidDocument
		}
		seen[o.String()] = true
		values, e := children(pair[1])
		if e != nil || len(values) == 0 {
			return ErrInvalidDocument
		}
		switch {
		case o.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 6}):
			return ErrUnsupported // Countersignatures are outside attached SignedData-v1.
		case o.Equal(oidContentType):
			if len(values) != 1 || !isOID(values[0], oidData) {
				return ErrInvalidDocument
			}
			foundType = true
		case o.Equal(oidMessageDigest):
			if len(values) != 1 || !tag(values[0], 0, 4, false) {
				return ErrInvalidDocument
			}
			h := d.hash.New()
			h.Write(d.content)
			if !bytes.Equal(values[0].Bytes, h.Sum(nil)) {
				return ErrInvalidSignature
			}
			foundDigest = true
		case o.Equal(oidSigningTime):
			if len(values) != 1 || (!tag(values[0], 0, 23, false) && !tag(values[0], 0, 24, false)) {
				return ErrInvalidDocument
			}
			var ignored time.Time
			rest, e := asn1.Unmarshal(values[0].FullBytes, &ignored)
			if e != nil || len(rest) != 0 {
				return ErrInvalidDocument
			}
		}
	}
	if !foundType || !foundDigest {
		return ErrInvalidDocument
	}
	d.signed = bytes.Clone(v.FullBytes)
	d.signed[0] = 0x31 // DER SET OF, not the IMPLICIT [0] wire tag.
	return nil
}
