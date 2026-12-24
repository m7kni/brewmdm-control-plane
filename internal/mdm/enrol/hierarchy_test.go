package enrol

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

func hierarchyFixture(t *testing.T, pathLength int) SCEPAuthority {
	t.Helper()
	return hierarchyFixtureWithUsage(t, pathLength, x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment)
}

func hierarchyFixtureWithUsage(t *testing.T, pathLength int, usage x509.KeyUsage) SCEPAuthority {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: pathLength, MaxPathLenZero: pathLength == 0, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuerTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: usage}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, root, &issuerKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	return SCEPAuthority{Certificate: issuer, Root: root, Key: issuerKey, RenewalWindow: 30 * 24 * time.Hour, Challenges: &singleUseChallenges{}, Revocations: &renewalAuthorizer{}, Now: func() time.Time { return now }}
}

func TestGetCACertReturnsValidatedHierarchy(t *testing.T) {
	authority := hierarchyFixture(t, 1)
	response := httptest.NewRecorder()
	authority.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/mdm/v1/scep?operation=GetCACert", nil))
	if response.Code != 200 {
		t.Fatalf("status=%d", response.Code)
	}
	message, err := pkcs7.Parse(response.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(message.Certificates) != 2 {
		t.Fatalf("CA certificates=%d, want issuer and root", len(message.Certificates))
	}
	foundRoot := false
	for _, certificate := range message.Certificates {
		foundRoot = foundRoot || certificate.Equal(authority.Root)
	}
	if !foundRoot {
		t.Fatal("root absent")
	}
}

func TestRenewalEnforcesRootPathLength(t *testing.T) {
	for _, pathLength := range []int{1, 0} {
		authority := hierarchyFixture(t, pathLength)
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		csr := certificateRequest(t, key, "existing-device", "")
		signer, err := authority.issue(csr)
		if err != nil {
			t.Fatal(err)
		}
		raw := scepRequest(t, scep.RenewalReq, authority.Certificate, signer, key, csr)
		_, err = authority.authorizeRenewal(context.Background(), raw)
		if pathLength == 1 && err != nil {
			t.Fatalf("valid hierarchy refused: %v", err)
		}
		if pathLength == 0 && err == nil {
			t.Fatal("renewal bypassed root path length constraint")
		}
	}
}
