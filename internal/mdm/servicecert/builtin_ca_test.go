package servicecert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

type caCustodyStub struct{}

func (caCustodyStub) SealMDMServiceCAKey(_ context.Context, _ string, _ []byte) (brewcrypto.SealedMDMServiceCAKey, error) {
	return brewcrypto.SealedMDMServiceCAKey{}, nil
}

func (caCustodyStub) OpenMDMServiceCAKey(_ context.Context, _ string, _ brewcrypto.SealedMDMServiceCAKey) ([]byte, error) {
	return nil, nil
}

func builtInLimits(t *testing.T) adminapi.ServiceCertificateLimits {
	t.Helper()
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

// The distribution points sit on the device origin under the issuing CA id,
// and the origin is the only part of the configuration they take.
func TestBuiltInCAURLsUseTheDeviceOrigin(t *testing.T) {
	limits := builtInLimits(t)
	ca, err := NewBuiltInCA(new(pgxpool.Pool), caCustodyStub{}, limits, "https://devices.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.MustParse("8a3c9d4e-1f2b-4c5d-9e6f-7a8b9c0d1e2f")
	if got := ca.CRLURL(id); got != "https://devices.example.test/mdm/v1/service-ca/issuers/8a3c9d4e-1f2b-4c5d-9e6f-7a8b9c0d1e2f/crl" {
		t.Fatalf("CRL URL = %q", got)
	}
	if got := ca.IssuerURL(id); got != "https://devices.example.test/mdm/v1/service-ca/issuers/8a3c9d4e-1f2b-4c5d-9e6f-7a8b9c0d1e2f/certificate" {
		t.Fatalf("issuer URL = %q", got)
	}
	for _, origin := range []string{"", "devices.example.test", "https://devices.example.test/mdm", "https://devices.example.test?x=1", "https://user@devices.example.test", "ftp://devices.example.test"} {
		if _, err := NewBuiltInCA(new(pgxpool.Pool), caCustodyStub{}, limits, origin); err == nil {
			t.Errorf("origin %q accepted", origin)
		}
	}
	if _, err := NewBuiltInCA(nil, caCustodyStub{}, limits, "https://devices.example.test"); err == nil {
		t.Error("nil pool accepted")
	}
	if _, err := NewBuiltInCA(new(pgxpool.Pool), nil, limits, "https://devices.example.test"); err == nil {
		t.Error("nil custody accepted")
	}
	if _, err := NewBuiltInCA(new(pgxpool.Pool), caCustodyStub{}, adminapi.ServiceCertificateLimits{}, "https://devices.example.test"); err == nil {
		t.Error("zero limits accepted")
	}
}

func TestParseIssuerIDAcceptsOnlyCanonicalIDs(t *testing.T) {
	const canonical = "8a3c9d4e-1f2b-4c5d-9e6f-7a8b9c0d1e2f"
	if id, ok := ParseIssuerID(canonical); !ok || id.String() != canonical {
		t.Fatalf("canonical id = %v %t", id, ok)
	}
	for _, value := range []string{"", strings.ToUpper(canonical), strings.ReplaceAll(canonical, "-", ""), "{" + canonical + "}", "urn:uuid:" + canonical, uuid.Nil.String(), canonical + "0"} {
		if _, ok := ParseIssuerID(value); ok {
			t.Errorf("%q accepted", value)
		}
	}
}

// An uploaded certificate is one CERTIFICATE block within the DER bound, with
// nothing else beside it: never a key, never a bundle.
func TestSingleCertificatePEM(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "throwaway"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(3600, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if got, ok := singleCertificatePEM(append([]byte("\n  "), append(block, '\n')...), uint64(len(der))); !ok || string(got) != string(der) {
		t.Fatal("one certificate refused")
	}
	firstLine := block[:bytes.IndexByte(block, '\n')+1]
	for name, raw := range map[string][]byte{
		"empty":                nil,
		"two":                  append(append([]byte{}, block...), block...),
		"leading text":         append([]byte("unexpected preamble\n"), block...),
		"trailing":             append(append([]byte{}, block...), []byte("junk")...),
		"unfinished first PEM": append(append([]byte{}, firstLine...), block...),
		"private key":          pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"headers":              pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: der}),
		"not PEM":              der,
	} {
		if _, ok := singleCertificatePEM(raw, uint64(len(der))); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := singleCertificatePEM(block, uint64(len(der))-1); ok {
		t.Error("certificate over the bound accepted")
	}
}
