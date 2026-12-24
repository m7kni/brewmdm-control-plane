package enrol

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"

	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
)

// Apple Enterprise Attestation Root CA, fetched from Apple's certificate authority.
//
//go:embed apple_enterprise_root.cer
var appleEnterpriseRoot []byte

type appleEvidence struct {
	spki, leaf, root    [32]byte
	serial, udid, sepos string
}

func pinnedAppleRoot() (*x509.Certificate, error) {
	return x509.ParseCertificate(appleEnterpriseRoot)
}

func verifyAppleEvidence(raw []byte, token string, root *x509.Certificate, now time.Time) (appleEvidence, error) {
	var obj struct {
		Format    string `cbor:"fmt"`
		Statement struct {
			Chain [][]byte `cbor:"x5c"`
		} `cbor:"attStmt"`
	}
	decoder, err := (cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		MaxNestedLevels:  acmeIngressLimits.CBORMaxNestedLevels,
		MaxArrayElements: acmeIngressLimits.CBORMaxArrayElements,
		MaxMapPairs:      acmeIngressLimits.CBORMaxMapPairs,
		TagsMd:           cbor.TagsForbidden,
	}).DecMode()
	if err != nil || root == nil || token == "" || now.IsZero() || decoder.Unmarshal(raw, &obj) != nil || obj.Format != "apple" || len(obj.Statement.Chain) < acmeIngressLimits.AttestationMinChainCertificates {
		return appleEvidence{}, ErrIdentityRefused
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	leaf, err := x509.ParseCertificate(obj.Statement.Chain[0])
	if err != nil || leaf.IsCA {
		return appleEvidence{}, ErrIdentityRefused
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || (key.Curve != elliptic.P256() && key.Curve != elliptic.P384()) {
		return appleEvidence{}, ErrIdentityRefused
	}
	for _, der := range obj.Statement.Chain[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil || !suppliedkey.Supported(cert.PublicKey) {
			return appleEvidence{}, ErrIdentityRefused
		}
		intermediates.AddCert(cert)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return appleEvidence{}, ErrIdentityRefused
	}
	evidence := appleEvidence{spki: sha256.Sum256(leaf.RawSubjectPublicKeyInfo), leaf: sha256.Sum256(leaf.Raw), root: sha256.Sum256(root.Raw)}
	expected := sha256.Sum256([]byte(token))
	fresh := false
	for _, ext := range leaf.Extensions {
		switch ext.Id.String() {
		case "1.2.840.113635.100.8.11.1":
			fresh = bytes.Equal(ext.Value, expected[:])
		case "1.2.840.113635.100.8.9.1":
			evidence.serial = string(ext.Value)
		case "1.2.840.113635.100.8.9.2":
			evidence.udid = string(ext.Value)
		case "1.2.840.113635.100.8.10.2":
			evidence.sepos = string(ext.Value)
		}
	}
	if !fresh || evidence.serial == "" {
		return appleEvidence{}, ErrIdentityRefused
	}
	return evidence, nil
}
