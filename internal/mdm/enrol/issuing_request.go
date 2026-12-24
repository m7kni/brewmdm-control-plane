package enrol

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// File names inside an issuing directory. mdm-issuing-request writes the first
// two; mdm-issuing-install adds runtime.json, root.pem and reference.env.
const (
	issuingKeyFile     = "issuing-key.pem"
	issuingRequestFile = "issuing-request.pem"
)

// maxHierarchyFileBytes bounds every hierarchy file read from disk, the same
// bound LoadAuthority puts on runtime.json.
const maxHierarchyFileBytes = 65536

// RequestIssuingCertificate creates a new private directory holding a fresh
// issuing key and a certificate request for an operator's own certificate
// authority to sign. It creates no root: the operator's hierarchy is the trust
// anchor. The request asks for what the issuing CA needs and no more: a
// certificate authority of path length zero that may sign certificates, sign
// SCEP replies and decrypt SCEP request envelopes.
func RequestIssuingCertificate(directory string) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || strings.ContainsAny(directory, "\r\n") {
		return errors.New("SCEP issuing directory must be canonical and absolute")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	constraints, err := asn1.Marshal(struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional,default:-1"`
	}{IsCA: true})
	if err != nil {
		return err
	}
	// RFC 5280 numbers key usage bits from the most significant bit of the
	// first octet, and DER drops the trailing zero bits.
	usageBits := bits.Reverse8(byte(x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment))
	usage, err := asn1.Marshal(asn1.BitString{Bytes: []byte{usageBits}, BitLength: 8 - bits.TrailingZeros8(usageBits)})
	if err != nil {
		return err
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "BrewMDM MDM Device CA"},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: constraints},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: usage},
		},
	}, key)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(private)
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	defer clear(privatePEM)
	if err := os.Mkdir(directory, 0700); err != nil {
		return errors.New("SCEP issuing directory must not exist")
	}
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{issuingKeyFile, privatePEM},
		{issuingRequestFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: request})},
	} {
		if err := writeNewPrivateFile(filepath.Join(directory, entry.name), entry.data); err != nil {
			return errors.New("SCEP issuing request write incomplete; remove the directory and run the request again")
		}
	}
	return nil
}

// InstallIssuingCertificate completes a directory made by
// RequestIssuingCertificate. certificatePath names the issuing certificate the
// operator's certificate authority returned; chainPath names a PEM file with
// that authority's self-signed root and any intermediates, in any order. The
// hierarchy passes the same checks LoadAuthority applies before anything is
// written, and existing runtime material is never replaced.
func InstallIssuingCertificate(directory, certificatePath, chainPath string) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || strings.ContainsAny(directory, "\r\n") {
		return errors.New("SCEP issuing directory must be canonical and absolute")
	}
	keyPEM, err := readHierarchyFile(filepath.Join(directory, issuingKeyFile), true)
	if err != nil {
		return errors.New("SCEP issuing key unavailable: the directory must come from mdm-issuing-request")
	}
	defer clear(keyPEM)
	key, err := parseIssuingKey(keyPEM)
	if err != nil {
		return err
	}
	certificatePEM, err := readHierarchyFile(certificatePath, false)
	if err != nil {
		return errors.New("SCEP issuing certificate unavailable")
	}
	issuer, err := parseCertificate(string(certificatePEM))
	if err != nil {
		return err
	}
	chainPEM, err := readHierarchyFile(chainPath, false)
	if err != nil {
		return errors.New("SCEP certificate chain unavailable")
	}
	supplied, err := parseCertificates(string(chainPEM))
	if err != nil {
		return err
	}
	var root *x509.Certificate
	var intermediates []*x509.Certificate
	for _, certificate := range supplied {
		switch {
		case certificate.Equal(issuer):
			// An exported chain often repeats the certificate it belongs to.
		case bytes.Equal(certificate.RawSubject, certificate.RawIssuer) && certificate.CheckSignatureFrom(certificate) == nil:
			if root != nil && !root.Equal(certificate) {
				return errors.New("SCEP certificate chain must hold exactly one self-signed root")
			}
			root = certificate
		case !slices.ContainsFunc(intermediates, certificate.Equal):
			intermediates = append(intermediates, certificate)
		}
	}
	if root == nil {
		return errors.New("SCEP certificate chain must hold exactly one self-signed root")
	}
	authority := SCEPAuthority{Certificate: issuer, Root: root, Intermediates: intermediates, Key: key, RenewalWindow: issuingRenewalWindow}
	path, err := authority.verifiedHierarchy()
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(private)
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	defer clear(privatePEM)
	rootPEM := encodeCertificates(root)
	material := RuntimeMaterial{Version: "1", IssuingCertificatePEM: string(encodeCertificates(issuer)), IssuingPrivateKeyPEM: string(privatePEM), RootCertificatePEM: string(rootPEM), ChainCertificatesPEM: string(encodeCertificates(path[1 : len(path)-1]...))}
	raw, err := json.Marshal(material)
	if err != nil {
		return err
	}
	defer clear(raw)
	entries := []struct {
		name string
		data []byte
	}{
		{"runtime.json", raw},
		{"root.pem", rootPEM},
		{"reference.env", []byte("BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE=" + filepath.Join(directory, "runtime.json") + "\nBREWMDM_MDM_SCEP_CA_SECRET_VERSION=1\n")},
	}
	for _, entry := range entries {
		if _, err := os.Lstat(filepath.Join(directory, entry.name)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("SCEP runtime material is already installed in this directory")
		}
	}
	for _, entry := range entries {
		if err := writeNewPrivateFile(filepath.Join(directory, entry.name), entry.data); err != nil {
			return errors.New("SCEP runtime material write incomplete; preserve destination for recovery")
		}
	}
	return nil
}

func encodeCertificates(certificates ...*x509.Certificate) []byte {
	var out bytes.Buffer
	for _, certificate := range certificates {
		// Writing to a bytes.Buffer cannot fail.
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	}
	return out.Bytes()
}

// readHierarchyFile reads one bounded regular file. A private file must be
// readable by its owner alone.
func readHierarchyFile(path string, private bool) ([]byte, error) {
	file, err := os.Open(path) // #nosec G304 -- operator-named hierarchy input, bounded and required to be a regular file below.
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (private && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("hierarchy input must be a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxHierarchyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxHierarchyFileBytes {
		clear(raw)
		return nil, errors.New("hierarchy input too large")
	}
	return raw, nil
}

// writeNewPrivateFile creates a mode 0600 file and never replaces one.
func writeNewPrivateFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- fixed file name inside the operator's own hierarchy directory.
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
