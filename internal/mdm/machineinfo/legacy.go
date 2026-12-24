package machineinfo

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- Apple's legacy iPhone device identity is SHA-1; accepted only on the pinned legacy path.
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"time"
)

// Apple signs ADE MachineInfo on iPhone with its legacy device identity: an
// RSA-1024 SHA-1 leaf under the Apple iPhone Device CA (RSA-1024, expired
// 2014), itself under the Apple iPhone Certification Authority (RSA-2048,
// expired 2022) and the pinned Apple Root CA. Every link is SHA-1. Go's x509
// path building refuses all of that, so the legacy path is separate and narrow:
// both intermediates are exact pinned bytes, proved at construction to be
// signed by the pinned root, and only the leaf varies.

//go:embed apple_iphone_ca.pem
var legacyIPhoneCAPEM []byte

//go:embed apple_iphone_device_ca.pem
var legacyDeviceCAPEM []byte

const (
	legacyIPhoneCAPin = "e4e2936d3c076ec4aea8ac37277524950ca005894b39bba2d347fa33155ae5fa"
	legacyDeviceCAPin = "76f27d00e1333bc88de0e2916c38c9a7f2b75774c25a794c092a80e3c4c66cce"
)

// legacyAnchors are the two pinned Apple iPhone intermediates. Their own
// validity periods are not checked: they act as anchors, not as path members.
type legacyAnchors struct {
	iphoneCA, deviceCA *x509.Certificate
}

func loadLegacyAnchors(root *x509.Certificate) (*legacyAnchors, error) {
	iphone, e := pinnedCertificate(legacyIPhoneCAPEM, legacyIPhoneCAPin)
	if e != nil {
		return nil, e
	}
	device, e := pinnedCertificate(legacyDeviceCAPEM, legacyDeviceCAPin)
	if e != nil {
		return nil, e
	}
	return newLegacyAnchors(root, iphone, device)
}

func newLegacyAnchors(root, iphone, device *x509.Certificate) (*legacyAnchors, error) {
	if root == nil || iphone == nil || device == nil {
		return nil, ErrUnavailable
	}
	for _, link := range []struct{ child, parent *x509.Certificate }{{iphone, root}, {device, iphone}} {
		c := link.child
		if !c.IsCA || !c.BasicConstraintsValid || c.KeyUsage&x509.KeyUsageCertSign == 0 || !legacyKey(c.PublicKey) || legacyIssued(c, link.parent) != nil {
			return nil, ErrUnavailable
		}
	}
	return &legacyAnchors{iphoneCA: iphone, deviceCA: device}, nil
}

func pinnedCertificate(raw []byte, pin string) (*x509.Certificate, error) {
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrUnavailable
	}
	digest := sha256.Sum256(b.Bytes)
	if hex.EncodeToString(digest[:]) != pin {
		return nil, ErrUnavailable
	}
	c, e := x509.ParseCertificate(b.Bytes)
	if e != nil {
		return nil, ErrUnavailable
	}
	return c, nil
}

// legacyKey admits the RSA sizes Apple's legacy device identity uses.
func legacyKey(key any) bool {
	k, ok := key.(*rsa.PublicKey)
	return ok && (k.N.BitLen() == 1024 || k.N.BitLen() == 2048) && k.E == 65537
}

// legacyIssued checks one RSA PKCS#1 v1.5 link signed with SHA-1 or SHA-256,
// with both AlgorithmIdentifiers identical and parameter-free.
func legacyIssued(c, issuer *x509.Certificate) error {
	k, ok := issuer.PublicKey.(*rsa.PublicKey)
	if !ok || !legacyKey(k) || !bytes.Equal(c.RawIssuer, issuer.RawSubject) {
		return ErrInvalidSignature
	}
	var h crypto.Hash
	switch c.SignatureAlgorithm {
	case x509.SHA1WithRSA:
		h = crypto.SHA1
	case x509.SHA256WithRSA:
		h = crypto.SHA256
	default:
		return ErrUnsupported
	}
	if !sameSignatureAlgorithm(c) {
		return ErrUnsupported
	}
	var digest []byte
	if h == crypto.SHA1 {
		d := sha1.Sum(c.RawTBSCertificate) // #nosec G401 -- pinned legacy Apple device identity only.
		digest = d[:]
	} else {
		d := sha256.Sum256(c.RawTBSCertificate)
		digest = d[:]
	}
	if rsa.VerifyPKCS1v15(k, h, digest, c.Signature) != nil {
		return ErrInvalidSignature
	}
	return nil
}

// checkLegacyChain admits only leaf -> pinned Device CA -> pinned iPhone CA ->
// pinned root. Every certificate the document carries must be the leaf or one
// of those exact certificates. The leaf's own validity period is enforced.
func (v *Verifier) checkLegacyChain(leaf *x509.Certificate, certs []*x509.Certificate, now time.Time) ([]*x509.Certificate, error) {
	a := v.legacy
	if a == nil {
		return nil, ErrUnsupported
	}
	root, e := x509.ParseCertificate(v.rootDER)
	if e != nil {
		return nil, ErrUnavailable
	}
	for _, c := range certs {
		if bytes.Equal(c.Raw, leaf.Raw) || bytes.Equal(c.Raw, a.deviceCA.Raw) || bytes.Equal(c.Raw, a.iphoneCA.Raw) || bytes.Equal(c.Raw, root.Raw) {
			continue
		}
		return nil, ErrUnsupported
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !legacyKey(leaf.PublicKey) || len(leaf.UnhandledCriticalExtensions) != 0 {
		return nil, ErrInvalidSignature
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, ErrUnsupported
	}
	if e := legacyIssued(leaf, a.deviceCA); e != nil {
		return nil, e
	}
	if v.limits.ChainDepth < 4 {
		return nil, ErrUnsupported
	}
	return []*x509.Certificate{leaf, a.deviceCA, a.iphoneCA, root}, nil
}

// sameSignatureAlgorithm requires the TBS and outer AlgorithmIdentifiers to be
// byte-identical and parameter-free (NULL or absent).
func sameSignatureAlgorithm(cert *x509.Certificate) bool {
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
	if len(tbs) <= index || !bytes.Equal(tbs[index].FullBytes, outer[1].FullBytes) {
		return false
	}
	_, p, e := parseAlgorithm(outer[1])
	return e == nil && nullOrAbsent(p)
}
