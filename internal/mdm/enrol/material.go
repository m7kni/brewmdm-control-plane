package enrol

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RuntimeMaterial is a versioned instance-owned file supplied by deployment.
// It contains the issuing key and public hierarchy, never the offline root key.
type RuntimeMaterial struct {
	Version               string `json:"version"`
	IssuingCertificatePEM string `json:"issuing_certificate_pem"`
	IssuingPrivateKeyPEM  string `json:"issuing_private_key_pem"`
	RootCertificatePEM    string `json:"root_certificate_pem"`
	// ChainCertificatesPEM holds the certificates between the root and the
	// issuing certificate, in any order, when an operator's own certificate
	// authority signed the issuing certificate. BootstrapHierarchy leaves it
	// out: its root signs the issuing certificate directly.
	ChainCertificatesPEM string `json:"chain_certificates_pem,omitempty"`
}

// issuingRenewalWindow is the guard band before the issuing CA's own expiry.
const issuingRenewalWindow = 30 * 24 * time.Hour

// LoadAuthority resolves one exact file reference once at process startup.
// A legacy store may be unbound for offline material inspection/signing; its
// live SCEP operations still refuse a missing pool. Any ADE configuration must
// retain the complete original graph before material is read, without probing
// database readiness or treating an incomplete ADE store as legacy.
func LoadAuthority(reference, version string, store *PostgresIdentityStore) (*SCEPAuthority, error) {
	if store == nil || ((store.core != nil || store.preparation != nil || store.owner != nil) && !store.configuredADE()) {
		return nil, errors.New("SCEP identity store unavailable")
	}
	if !filepath.IsAbs(reference) || filepath.Clean(reference) != reference || version == "" {
		return nil, errors.New("SCEP runtime reference must name a canonical absolute file and version")
	}
	file, err := os.Open(reference) // #nosec G304 -- administrator-configured canonical absolute runtime reference, private regular file checked below.
	if err != nil {
		return nil, errors.New("SCEP runtime material unavailable")
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("SCEP runtime material requires a private regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || len(raw) > 65536 {
		return nil, errors.New("SCEP runtime material invalid")
	}
	defer clear(raw)
	var material RuntimeMaterial
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&material); err != nil {
		return nil, errors.New("SCEP runtime material invalid")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || material.Version != version {
		return nil, errors.New("SCEP runtime material version mismatch")
	}
	issuer, err := parseCertificate(material.IssuingCertificatePEM)
	if err != nil {
		return nil, err
	}
	root, err := parseCertificate(material.RootCertificatePEM)
	if err != nil {
		return nil, err
	}
	intermediates, err := parseCertificates(material.ChainCertificatesPEM)
	if err != nil {
		return nil, err
	}
	key, err := parseIssuingKey([]byte(material.IssuingPrivateKeyPEM))
	if err != nil {
		return nil, err
	}
	authority := &SCEPAuthority{Certificate: issuer, Root: root, Intermediates: intermediates, Key: key, RenewalWindow: issuingRenewalWindow, Challenges: store, Revocations: store, Recorder: store}
	path, err := authority.verifiedHierarchy()
	if err != nil {
		return nil, err
	}
	// Keep the verified order, nearest the issuing certificate first, whatever
	// order the file listed the chain in.
	authority.Intermediates = path[1 : len(path)-1]
	return authority, nil
}

func parseIssuingKey(value []byte) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode(value)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("SCEP issuing key invalid")
	}
	defer clear(block.Bytes)
	keyValue, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("SCEP issuing key invalid")
	}
	key, ok := keyValue.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 2048 || key.Validate() != nil {
		return nil, errors.New("SCEP issuing key invalid")
	}
	return key, nil
}

// parseCertificates reads zero or more PEM certificates and nothing else.
func parseCertificates(value string) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	rest := []byte(value)
	for len(bytes.TrimSpace(rest)) != 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("SCEP public certificate invalid")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("SCEP public certificate invalid")
		}
		certificates = append(certificates, certificate)
	}
	return certificates, nil
}

func parseCertificate(value string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(value))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("SCEP public certificate invalid")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("SCEP public certificate invalid")
	}
	return certificate, nil
}

// verifiedHierarchy checks the issuing certificate, its key and the public
// hierarchy above it, and returns that hierarchy in order: the issuing
// certificate, each intermediate, then the self-signed root. The root may be
// BrewMDM's own or an operator's, and may state any path length or none.
func (authority SCEPAuthority) verifiedHierarchy() ([]*x509.Certificate, error) {
	if authority.Root == nil || authority.Certificate == nil || authority.Key == nil {
		return nil, errors.New("SCEP hierarchy incomplete")
	}
	root, issuer := authority.Root, authority.Certificate
	key, ok := issuer.PublicKey.(*rsa.PublicKey)
	if !ok || !key.Equal(&authority.Key.PublicKey) || root.Equal(issuer) || !root.IsCA || !root.BasicConstraintsValid || !issuer.IsCA || !issuer.BasicConstraintsValid || root.CheckSignatureFrom(root) != nil {
		return nil, errors.New("SCEP hierarchy invalid")
	}
	// This issuer also signs SCEP responses and decrypts request envelopes.
	// RFC 8894 section 2.1.2 requires the corresponding transport usages.
	const requiredUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	if issuer.KeyUsage&requiredUsage != requiredUsage {
		return nil, errors.New("SCEP issuing CA key usage requires certificate signing, digital signature and key encipherment")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	for _, certificate := range authority.Intermediates {
		if certificate == nil || certificate.Equal(root) || certificate.Equal(issuer) {
			return nil, errors.New("SCEP certificate chain must hold only the certificates between the issuing CA and its root")
		}
		intermediates.AddCert(certificate)
	}
	chains, err := issuer.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: authority.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil, errors.New("SCEP hierarchy invalid")
	}
	// Every supplied certificate must be on the path: GetCACert and signed
	// profiles carry the whole chain, so a stray certificate is refused here.
	var path []*x509.Certificate
	for _, chain := range chains {
		if len(chain) == len(authority.Intermediates)+2 {
			path = chain
			break
		}
	}
	if path == nil {
		return nil, errors.New("SCEP certificate chain must hold only the certificates between the issuing CA and its root")
	}
	// Verification treats the issuing CA as the end of the path, so it does not
	// count that CA against any path length above it. Device identities sit
	// below it: count it here. A certificate with no path length permits any.
	for above, certificate := range path[1:] {
		if (certificate.MaxPathLenZero || certificate.MaxPathLen > 0) && above+1 > certificate.MaxPathLen {
			return nil, errors.New("SCEP hierarchy exceeds a certificate authority path length")
		}
	}
	if !issuer.NotAfter.Add(-authority.RenewalWindow).After(authority.now()) {
		return nil, errors.New("SCEP issuing CA renewal required")
	}
	return path, nil
}

// BootstrapHierarchy creates a new private directory and refuses any existing
// destination. Move the offline root to recovery custody before serving requests.
func BootstrapHierarchy(directory string) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || strings.ContainsAny(directory, "\r\n") {
		return errors.New("SCEP bootstrap directory must be canonical and absolute")
	}
	rootKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return err
	}
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	rootTemplate := &x509.Certificate{SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: "BrewMDM Root Certification Authority"}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(10 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return err
	}
	issuerTemplate := &x509.Certificate{SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: "BrewMDM MDM Device CA"}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(3 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, root, &issuerKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	issuerPKCS8, err := x509.MarshalPKCS8PrivateKey(issuerKey)
	if err != nil {
		return err
	}
	defer clear(issuerPKCS8)
	rootPKCS8, err := x509.MarshalPKCS8PrivateKey(rootKey)
	if err != nil {
		return err
	}
	defer clear(rootPKCS8)
	material := RuntimeMaterial{Version: "1", IssuingCertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})), IssuingPrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: issuerPKCS8})), RootCertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))}
	raw, err := json.Marshal(material)
	if err != nil {
		return err
	}
	defer clear(raw)
	if err := os.Mkdir(directory, 0700); err != nil {
		return errors.New("SCEP bootstrap destination must not exist")
	}
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{"runtime.json", raw},
		{"offline-root.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rootPKCS8})},
		{"root.pem", []byte(material.RootCertificatePEM)},
		{"reference.env", []byte("BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE=" + filepath.Join(directory, "runtime.json") + "\nBREWMDM_MDM_SCEP_CA_SECRET_VERSION=1\n")},
	} {
		if err := os.WriteFile(filepath.Join(directory, entry.name), entry.data, 0600); err != nil {
			return errors.New("SCEP bootstrap write incomplete; preserve destination for recovery")
		}
	}
	return nil
}
func randomSerial() *big.Int {
	value, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		panic("cryptographic random source unavailable")
	}
	return value
}
