package filevault

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestEscrowSerialRetainsAll128RandomBits(t *testing.T) {
	input := make([]byte, 16)
	input[0] = 0x80
	serial, err := randomSerial(bytes.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if serial.BitLen() != 128 || !bytes.Equal(serial.Bytes(), input) {
		t.Fatalf("serial lost its high random bit: bit length %d", serial.BitLen())
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.SerialNumber.BitLen() != 128 || parsed.SerialNumber.Cmp(serial) != 0 {
		t.Fatal("parsed certificate lost the high serial bit")
	}
}

func TestEscrowSerialRetriesZero(t *testing.T) {
	input := make([]byte, 32)
	input[16] = 0x80
	serial, err := randomSerial(bytes.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if serial.BitLen() != 128 {
		t.Fatalf("serial after zero retry has %d bits", serial.BitLen())
	}
}

func TestEscrowCertificateTemplate(t *testing.T) {
	certDER, privateDER, err := generateCertificate(rand.Reader, 7, time.Date(2026, 9, 23, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	if cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment {
		t.Fatal("wrong basic constraints or key usage")
	}
	if cert.Subject.CommonName != "BrewMDM FileVault Recovery Key Escrow" || len(cert.Subject.OrganizationalUnit) != 1 || cert.Subject.OrganizationalUnit[0] != "epoch 7" {
		t.Fatal("wrong subject")
	}
	if strings.Contains(cert.Subject.String(), "localhost") || len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 {
		t.Fatal("hostname in certificate")
	}
	if len(cert.SubjectKeyId) == 0 || cert.SerialNumber.BitLen() > 128 || cert.NotAfter.Sub(cert.NotBefore) < 10*365*24*time.Hour {
		t.Fatal("serial, SKI, or validity")
	}
	criticalBasicConstraints := false
	for _, ext := range cert.Extensions {
		if ext.Id.Equal([]int{2, 5, 29, 19}) && ext.Critical {
			criticalBasicConstraints = true
		}
	}
	if !criticalBasicConstraints {
		t.Fatal("basic constraints is not critical")
	}
	if _, err := x509.ParsePKCS8PrivateKey(privateDER); err != nil {
		t.Fatal(err)
	}
}
