package serviceca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

// newHierarchy builds an offline root and an RSA issuing CA shaped by edit.
func newHierarchy(t *testing.T, edit func(root, issuer *x509.Certificate)) Authority {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Service Root"}, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(10 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	issuerTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Service Issuing CA"}, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(3 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: issuerUsage}
	if edit != nil {
		edit(rootTemplate, issuerTemplate)
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, root, &issuerKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	return Authority{Issuer: issuer, Root: root, Signer: issuerKey}
}

func deviceCSR(t *testing.T, key any, subject string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: subject}, DNSNames: []string{"asked.example.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func baseRequest(t *testing.T) Request {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Request{
		CSR:            deviceCSR(t, key, "asked-for-by-device"),
		Subject:        pkix.Name{CommonName: "C02TESTSERIAL", Organization: []string{"Example"}},
		SubjectAltName: SubjectAltName{DNSName: "c02testserial.example.test", RFC822Name: "user@example.test", NTPrincipalName: "user@example.test"},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		Validity:       365 * 24 * time.Hour,
		Backdate:       5 * time.Minute,
		MinimumRSABits: 2048,
		CRLURL:         "http://mdm.example.test/mdm/service-ca/crl",
		IssuerURL:      "http://mdm.example.test/mdm/service-ca/issuer.cer",
		Now:            testNow,
	}
}

// A two-tier hierarchy whose issuing CA can sign leaves, CRLs and the SCEP
// transport is accepted; each missing property is refused.
func TestValidateRequiresAnOnlineIssuerUnderAnOfflineRoot(t *testing.T) {
	if err := newHierarchy(t, nil).Validate(testNow, 2048); err != nil {
		t.Fatalf("valid hierarchy refused: %v", err)
	}
	for name, edit := range map[string]func(root, issuer *x509.Certificate){
		"issuer cannot decrypt SCEP envelopes": func(_, issuer *x509.Certificate) { issuer.KeyUsage &^= x509.KeyUsageKeyEncipherment },
		"issuer cannot sign CRLs":              func(_, issuer *x509.Certificate) { issuer.KeyUsage &^= x509.KeyUsageCRLSign },
		"issuer may issue CAs":                 func(_, issuer *x509.Certificate) { issuer.MaxPathLenZero = false; issuer.MaxPathLen = 1 },
		"root permits no issuing CA":           func(root, _ *x509.Certificate) { root.MaxPathLen = 0; root.MaxPathLenZero = true },
		"issuer expired":                       func(_, issuer *x509.Certificate) { issuer.NotAfter = testNow.Add(-time.Minute) },
	} {
		if err := newHierarchy(t, edit).Validate(testNow, 2048); !errors.Is(err, ErrHierarchy) {
			t.Errorf("%s: got %v, want ErrHierarchy", name, err)
		}
	}
	valid := newHierarchy(t, nil)
	other := newHierarchy(t, nil)
	for name, authority := range map[string]Authority{
		"signer is not the issuing key": {Issuer: valid.Issuer, Root: valid.Root, Signer: other.Signer},
		"issuer chains to another root": {Issuer: valid.Issuer, Root: other.Root, Signer: valid.Signer},
		"issuer is the root":            {Issuer: valid.Root, Root: valid.Root, Signer: valid.Signer},
		"no signer":                     {Issuer: valid.Issuer, Root: valid.Root},
	} {
		if err := authority.Validate(testNow, 2048); !errors.Is(err, ErrHierarchy) {
			t.Errorf("%s: got %v, want ErrHierarchy", name, err)
		}
	}
	if err := valid.Validate(testNow, 3072); !errors.Is(err, ErrHierarchy) {
		t.Errorf("issuing key below the RSA minimum: got %v, want ErrHierarchy", err)
	}
}

// The chain a relying party downloads is the issuing CA then the root, with
// no key material.
func TestChainPEMIsIssuerThenRootWithoutKeys(t *testing.T) {
	authority := newHierarchy(t, nil)
	rest := authority.ChainPEM()
	var got [][]byte
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			t.Fatalf("chain carries a %s block", block.Type)
		}
		got = append(got, block.Bytes)
	}
	if len(got) != 2 || !bytes.Equal(got[0], authority.Issuer.Raw) || !bytes.Equal(got[1], authority.Root.Raw) || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("chain is not issuer then root")
	}
}

// The leaf carries what the caller authorised, not what the CSR asked for,
// chains to the root for client authentication and names its CRL and issuer.
func TestIssueSignsTheAuthorisedLeaf(t *testing.T) {
	authority := newHierarchy(t, nil)
	request := baseRequest(t)
	issued, err := authority.Issue(rand.Reader, request)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	leaf := issued.Certificate
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(authority.Root)
	intermediates.AddCert(authority.Issuer)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: testNow, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("leaf does not chain for client authentication: %v", err)
	}
	if leaf.Subject.CommonName != "C02TESTSERIAL" || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "c02testserial.example.test" || len(leaf.EmailAddresses) != 1 || leaf.EmailAddresses[0] != "user@example.test" {
		t.Fatalf("leaf names are not the authorised ones: %v %v %v", leaf.Subject, leaf.DNSNames, leaf.EmailAddresses)
	}
	if upn := principalNames(t, leaf); len(upn) != 1 || upn[0] != "user@example.test" {
		t.Fatalf("leaf UPN = %v", upn)
	}
	if leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature || leaf.SerialNumber.Sign() <= 0 {
		t.Fatalf("leaf is not an end-entity signing certificate")
	}
	if len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != request.CRLURL || len(leaf.IssuingCertificateURL) != 1 || leaf.IssuingCertificateURL[0] != request.IssuerURL {
		t.Fatalf("leaf distribution points = %v %v", leaf.CRLDistributionPoints, leaf.IssuingCertificateURL)
	}
	if !leaf.NotBefore.Equal(testNow.Add(-5*time.Minute)) || !leaf.NotAfter.Equal(testNow.Add(365*24*time.Hour)) {
		t.Fatalf("leaf validity = %s to %s", leaf.NotBefore, leaf.NotAfter)
	}
	if !bytes.Equal(issued.DER, leaf.Raw) {
		t.Fatalf("issued DER and certificate differ")
	}
}

// A leaf never outlives its issuing CA.
func TestIssueCapsLifetimeAtTheIssuingCA(t *testing.T) {
	authority := newHierarchy(t, func(_, issuer *x509.Certificate) { issuer.NotAfter = testNow.Add(30 * 24 * time.Hour) })
	issued, err := authority.Issue(rand.Reader, baseRequest(t))
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if !issued.Certificate.NotAfter.Equal(authority.Issuer.NotAfter) {
		t.Fatalf("leaf ends %s, issuing CA ends %s", issued.Certificate.NotAfter, authority.Issuer.NotAfter)
	}
}

func TestIssueBoundsValidityByBothCertificatesInTheChain(t *testing.T) {
	for _, tc := range []struct {
		name            string
		rootStartsLater bool
	}{
		{"new issuer", false},
		{"new root", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start, end := testNow.Add(-time.Minute), testNow.Add(24*time.Hour)
			authority := newHierarchy(t, func(root, issuer *x509.Certificate) {
				root.NotAfter = end
				if tc.rootStartsLater {
					root.NotBefore = start
				} else {
					issuer.NotBefore = start
				}
			})
			request := baseRequest(t)
			issued, err := authority.Issue(rand.Reader, request)
			if err != nil {
				t.Fatal(err)
			}
			if leaf := issued.Certificate; !leaf.NotBefore.Equal(start) || !leaf.NotAfter.Equal(end) {
				t.Fatalf("leaf valid %s to %s, want %s to %s", leaf.NotBefore, leaf.NotAfter, start, end)
			}
			request.Now = end
			if _, err := authority.Issue(rand.Reader, request); !errors.Is(err, ErrRequest) {
				t.Fatalf("issuance without remaining chain lifetime: %v", err)
			}
		})
	}
}

// Configured extended key usages replace the client-authentication default.
func TestIssueUsesConfiguredExtendedKeyUsages(t *testing.T) {
	request := baseRequest(t)
	request.ExtKeyUsages = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 4}}
	issued, err := newHierarchy(t, nil).Issue(rand.Reader, request)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if got := issued.Certificate.ExtKeyUsage; len(got) != 1 || got[0] != x509.ExtKeyUsageEmailProtection {
		t.Fatalf("extended key usage = %v", got)
	}
}

func TestIssueRefusesUnsafeRequests(t *testing.T) {
	authority := newHierarchy(t, nil)
	weak, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- a deliberately weak key is the rejection fixture.
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Request){
		"tampered CSR": func(request *Request) {
			request.CSR = append([]byte(nil), request.CSR...)
			request.CSR[len(request.CSR)-1] ^= 0xff
		},
		"RSA key below the minimum": func(request *Request) { request.CSR = deviceCSR(t, weak, "weak") },
		"CA usage":                  func(request *Request) { request.KeyUsage |= x509.KeyUsageCertSign },
		"CRL signing usage":         func(request *Request) { request.KeyUsage = x509.KeyUsageCRLSign },
		"no key usage":              func(request *Request) { request.KeyUsage = 0 },
		"no lifetime":               func(request *Request) { request.Validity = 0 },
		"no CRL URL":                func(request *Request) { request.CRLURL = "" },
		"CRL URL not http":          func(request *Request) { request.CRLURL = "ldap://directory.example.test/crl" },
		"non-ASCII DNS name":        func(request *Request) { request.SubjectAltName.DNSName = "caf\xc3\xa9.example.test" },
		"no names at all":           func(request *Request) { request.Subject = pkix.Name{}; request.SubjectAltName = SubjectAltName{} },
		"issuing CA expired":        func(request *Request) { request.Now = authority.Issuer.NotAfter.Add(time.Minute) },
	} {
		request := baseRequest(t)
		edit(&request)
		if _, err := authority.Issue(rand.Reader, request); err == nil {
			t.Errorf("%s: issued", name)
		}
	}
}

// The CRL is signed by the issuing CA, names it by key identifier and lists
// each revoked serial with its reason.
func TestCRLListsRevocationsSignedByTheIssuer(t *testing.T) {
	authority := newHierarchy(t, nil)
	der, err := authority.CRL(rand.Reader, big.NewInt(3), testNow, testNow.Add(7*24*time.Hour), []Revocation{
		{Serial: big.NewInt(7001), RevokedAt: testNow.Add(-time.Hour), Reason: ReasonCessationOfOperation},
		{Serial: big.NewInt(7002), RevokedAt: testNow.Add(-2 * time.Hour), Reason: ReasonSuperseded},
	})
	if err != nil {
		t.Fatalf("crl: %v", err)
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := list.CheckSignatureFrom(authority.Issuer); err != nil {
		t.Fatalf("CRL signature: %v", err)
	}
	if list.Number.Cmp(big.NewInt(3)) != 0 || !bytes.Equal(list.AuthorityKeyId, authority.Issuer.SubjectKeyId) || !list.NextUpdate.Equal(testNow.Add(7*24*time.Hour)) {
		t.Fatalf("CRL metadata wrong")
	}
	reasons := map[string]int{}
	for _, entry := range list.RevokedCertificateEntries {
		reasons[entry.SerialNumber.String()] = entry.ReasonCode
	}
	if len(reasons) != 2 || reasons["7001"] != ReasonCessationOfOperation || reasons["7002"] != ReasonSuperseded {
		t.Fatalf("CRL entries = %v", reasons)
	}
	empty, err := authority.CRL(rand.Reader, big.NewInt(4), testNow, testNow.Add(time.Hour), nil)
	if err != nil {
		t.Fatalf("empty CRL: %v", err)
	}
	if list, err := x509.ParseRevocationList(empty); err != nil || len(list.RevokedCertificateEntries) != 0 {
		t.Fatalf("empty CRL unreadable or not empty: %v", err)
	}
}

func TestCRLRefusesInvalidInput(t *testing.T) {
	authority := newHierarchy(t, nil)
	hour := testNow.Add(time.Hour)
	for name, input := range map[string]struct {
		number  *big.Int
		next    time.Time
		revoked []Revocation
	}{
		"next update not after this update": {big.NewInt(1), testNow, nil},
		"no number":                         {nil, hour, nil},
		"unknown reason":                    {big.NewInt(1), hour, []Revocation{{Serial: big.NewInt(9), RevokedAt: testNow, Reason: 2}}},
		"no serial":                         {big.NewInt(1), hour, []Revocation{{RevokedAt: testNow}}},
	} {
		if _, err := authority.CRL(rand.Reader, input.number, testNow, input.next, input.revoked); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: got %v, want ErrRequest", name, err)
		}
	}
}

// A CRL names the issuing CA and must carry its signature: a signer holding
// another key would publish a list no relying party can verify.
func TestCRLRefusesASignerThatIsNotTheIssuingKey(t *testing.T) {
	valid, other := newHierarchy(t, nil), newHierarchy(t, nil)
	mismatched := Authority{Issuer: valid.Issuer, Root: valid.Root, Signer: other.Signer}
	if _, err := mismatched.CRL(rand.Reader, big.NewInt(1), testNow, testNow.Add(time.Hour), nil); !errors.Is(err, ErrHierarchy) {
		t.Fatalf("CRL with another key's signer: got %v, want ErrHierarchy", err)
	}
}

// principalNames reads the UPN otherNames from a certificate's
// subjectAltName extension.
func principalNames(t *testing.T, certificate *x509.Certificate) []string {
	t.Helper()
	var out []string
	for _, extension := range certificate.Extensions {
		if !extension.Id.Equal(oidSubjectAltName) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(extension.Value, &names); err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if name.Class != asn1.ClassContextSpecific || name.Tag != 0 {
				continue
			}
			// otherName is [0] IMPLICIT SEQUENCE { type-id OID, value [0] EXPLICIT ANY }.
			var typeID asn1.ObjectIdentifier
			rest, err := asn1.Unmarshal(name.Bytes, &typeID)
			if err != nil {
				t.Fatal(err)
			}
			var wrapped asn1.RawValue
			if _, err := asn1.Unmarshal(rest, &wrapped); err != nil || wrapped.Class != asn1.ClassContextSpecific || wrapped.Tag != 0 {
				t.Fatalf("otherName value is not [0] EXPLICIT: %v", err)
			}
			var value string
			if _, err := asn1.Unmarshal(wrapped.Bytes, &value); err != nil {
				t.Fatal(err)
			}
			if typeID.Equal(oidUserPrincipalName) {
				out = append(out, value)
			}
		}
	}
	return out
}
