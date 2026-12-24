// Package filevault owns server-side FileVault escrow certificate custody.
package filevault

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"strconv"
	"time"
)

func generateCertificate(random io.Reader, epoch int64, now time.Time) ([]byte, []byte, error) {
	if random == nil || epoch < 1 {
		return nil, nil, errors.New("invalid escrow certificate input")
	}
	key, err := rsa.GenerateKey(random, 2048)
	if err != nil {
		return nil, nil, errors.New("escrow key generation failed")
	}
	defer key.Precompute()
	serial, err := randomSerial(random)
	if err != nil {
		return nil, nil, err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	var publicInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(publicDER, &publicInfo); err != nil {
		return nil, nil, err
	}
	ski := sha256.Sum256(publicInfo.PublicKey.Bytes)
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "BrewMDM FileVault Recovery Key Escrow", OrganizationalUnit: []string{"epoch " + strconv.FormatInt(epoch, 10)}},
		NotBefore: now.UTC(), NotAfter: now.UTC().AddDate(10, 0, 0), SignatureAlgorithm: x509.SHA256WithRSA,
		BasicConstraintsValid: true, IsCA: false, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		SubjectKeyId: ski[:20],
	}
	// Force critical basic constraints; Go's template emits it for valid constraints.
	certDER, err := x509.CreateCertificate(random, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, errors.New("escrow certificate signing failed")
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, errors.New("escrow key serialization failed")
	}
	return certDER, privateDER, nil
}

func certificateDigest(der []byte) [sha256.Size]byte { return sha256.Sum256(der) }

func randomSerial(random io.Reader) (*big.Int, error) {
	serialBytes := make([]byte, 16)
	for range 8 {
		if _, err := io.ReadFull(random, serialBytes); err != nil {
			return nil, errors.New("escrow serial generation failed")
		}
		serial := new(big.Int).SetBytes(serialBytes)
		if serial.Sign() != 0 {
			return serial, nil
		}
	}
	return nil, errors.New("escrow serial is invalid")
}
