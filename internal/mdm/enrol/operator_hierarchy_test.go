package enrol

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

const scepTransportUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment

// operatorHierarchyShape describes a synthetic operator PKI: a self-signed
// root, intermediates below it, and this instance's issuing CA at the bottom.
// A path length of -1 means the certificate carries no path length, as a
// parsed certificate reports it.
type operatorHierarchyShape struct {
	rootPathLength         int
	intermediates          int
	intermediatePathLength int
	intermediateExpired    bool
	issuerPathLength       int
	issuerUsage            x509.KeyUsage
	issuerLifetime         time.Duration
}

type operatorHierarchy struct {
	root *x509.Certificate
	// intermediates are ordered nearest the issuing CA first.
	intermediates []*x509.Certificate
	issuer        *x509.Certificate
	issuerKey     *rsa.PrivateKey
}

func newOperatorHierarchy(t *testing.T, issuerKey *rsa.PrivateKey, shape operatorHierarchyShape) operatorHierarchy {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	template := func(serial int64, name string, pathLength int, usage x509.KeyUsage, notAfter time.Time) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-48 * time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true, MaxPathLen: pathLength, MaxPathLenZero: pathLength == 0, KeyUsage: usage}
	}
	sign := func(certificate, parent *x509.Certificate, public any, signer *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, certificate, parent, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	const authorityUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	rootKey := newKey()
	rootTemplate := template(1, "operator root", shape.rootPathLength, authorityUsage, now.Add(10*365*24*time.Hour))
	hierarchy := operatorHierarchy{root: sign(rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey), issuerKey: issuerKey}
	parent, parentKey := hierarchy.root, rootKey
	for n := range shape.intermediates {
		notAfter := now.Add(5 * 365 * 24 * time.Hour)
		if shape.intermediateExpired {
			notAfter = now.Add(-time.Hour)
		}
		key := newKey()
		certificate := sign(template(int64(10+n), fmt.Sprintf("operator intermediate %d", n+1), shape.intermediatePathLength, authorityUsage, notAfter), parent, &key.PublicKey, parentKey)
		hierarchy.intermediates = append([]*x509.Certificate{certificate}, hierarchy.intermediates...)
		parent, parentKey = certificate, key
	}
	hierarchy.issuer = sign(template(100, "operator-signed issuing CA", shape.issuerPathLength, shape.issuerUsage, now.Add(shape.issuerLifetime)), parent, &issuerKey.PublicKey, parentKey)
	return hierarchy
}

// writeOperatorMaterial writes the file an operator delivers, field by field,
// so the test states the on-disk contract and not the Go type.
func writeOperatorMaterial(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, root *x509.Certificate, chain []*x509.Certificate) string {
	t.Helper()
	private, err := x509.MarshalPKCS8PrivateKey(issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(certificates ...*x509.Certificate) string {
		var out bytes.Buffer
		for _, certificate := range certificates {
			if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}); err != nil {
				t.Fatal(err)
			}
		}
		return out.String()
	}
	document := map[string]string{
		"version":                 "1",
		"issuing_certificate_pem": encode(issuer),
		"issuing_private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})),
		"root_certificate_pem":    encode(root),
	}
	if len(chain) > 0 {
		document["chain_certificates_pem"] = encode(chain...)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "runtime.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func scepCACertificates(t *testing.T, authority *SCEPAuthority) (raw []byte, certificates []*x509.Certificate) {
	t.Helper()
	response := httptest.NewRecorder()
	authority.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/mdm/v1/scep?operation=GetCACert", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GetCACert status=%d", response.Code)
	}
	raw = response.Body.Bytes()
	message, err := pkcs7.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, message.Certificates
}

// An operator's own certificate authority may sign the issuing CA: directly
// from a root that states no path length, or through intermediates. Anything
// that does not chain, breaks a path length, cannot serve the SCEP transport
// or is close to expiry stays refused.
func TestRuntimeMaterialOperatorHierarchy(t *testing.T) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	deviceKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	valid := operatorHierarchyShape{rootPathLength: -1, intermediatePathLength: -1, issuerPathLength: 0, issuerUsage: scepTransportUsage, issuerLifetime: 3 * 365 * 24 * time.Hour}
	shaped := func(change func(*operatorHierarchyShape)) operatorHierarchyShape {
		shape := valid
		change(&shape)
		return shape
	}
	unrelated := newOperatorHierarchy(t, issuerKey, shaped(func(shape *operatorHierarchyShape) { shape.intermediates = 1 }))
	supplied := func(hierarchy operatorHierarchy) []*x509.Certificate { return hierarchy.intermediates }
	none := func(operatorHierarchy) []*x509.Certificate { return nil }
	for _, test := range []struct {
		name   string
		shape  operatorHierarchyShape
		root   func(operatorHierarchy) *x509.Certificate
		chain  func(operatorHierarchy) []*x509.Certificate
		accept bool
	}{
		{name: "root without a path length signs the issuing CA", shape: valid, accept: true},
		{name: "root with path length one signs the issuing CA", shape: shaped(func(shape *operatorHierarchyShape) { shape.rootPathLength = 1 }), accept: true},
		{name: "one intermediate", shape: shaped(func(shape *operatorHierarchyShape) { shape.intermediates = 1 }), accept: true},
		{name: "two intermediates listed root side first", shape: shaped(func(shape *operatorHierarchyShape) { shape.intermediates = 2 }), accept: true, chain: func(hierarchy operatorHierarchy) []*x509.Certificate {
			return []*x509.Certificate{hierarchy.intermediates[1], hierarchy.intermediates[0]}
		}},
		{name: "root path length exactly covers the chain", shape: shaped(func(shape *operatorHierarchyShape) { shape.rootPathLength, shape.intermediates = 2, 1 }), accept: true},
		{name: "issuing CA without a path length", shape: shaped(func(shape *operatorHierarchyShape) { shape.issuerPathLength = -1 }), accept: true},

		{name: "root forbids any subordinate CA", shape: shaped(func(shape *operatorHierarchyShape) { shape.rootPathLength = 0 })},
		{name: "root path length shorter than the chain", shape: shaped(func(shape *operatorHierarchyShape) { shape.rootPathLength, shape.intermediates = 1, 1 })},
		{name: "intermediate forbids the issuing CA", shape: shaped(func(shape *operatorHierarchyShape) { shape.intermediates, shape.intermediatePathLength = 1, 0 })},
		{name: "intermediate missing from the chain", shape: shaped(func(shape *operatorHierarchyShape) { shape.intermediates = 1 }), chain: none},
		{name: "one of two intermediates missing", shape: shaped(func(shape *operatorHierarchyShape) { shape.intermediates = 2 }), chain: func(hierarchy operatorHierarchy) []*x509.Certificate {
			return hierarchy.intermediates[:1]
		}},
		{name: "unrelated certificate in the chain", shape: shaped(func(shape *operatorHierarchyShape) { shape.intermediates = 1 }), chain: func(hierarchy operatorHierarchy) []*x509.Certificate {
			return []*x509.Certificate{hierarchy.intermediates[0], unrelated.intermediates[0]}
		}},
		{name: "root repeated in the chain", shape: shaped(func(shape *operatorHierarchyShape) { shape.intermediates = 1 }), chain: func(hierarchy operatorHierarchy) []*x509.Certificate {
			return []*x509.Certificate{hierarchy.intermediates[0], hierarchy.root}
		}},
		{name: "issuing CA repeated in the chain", shape: valid, chain: func(hierarchy operatorHierarchy) []*x509.Certificate {
			return []*x509.Certificate{hierarchy.issuer}
		}},
		{name: "intermediate offered as the root", shape: shaped(func(shape *operatorHierarchyShape) { shape.intermediates = 1 }), chain: none, root: func(hierarchy operatorHierarchy) *x509.Certificate {
			return hierarchy.intermediates[0]
		}},
		{name: "expired intermediate", shape: shaped(func(shape *operatorHierarchyShape) { shape.intermediates, shape.intermediateExpired = 1, true })},
		{name: "issuing CA without certificate signing", shape: shaped(func(shape *operatorHierarchyShape) {
			shape.issuerUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		})},
		{name: "issuing CA without digital signature", shape: shaped(func(shape *operatorHierarchyShape) {
			shape.issuerUsage = x509.KeyUsageCertSign | x509.KeyUsageKeyEncipherment
		})},
		{name: "issuing CA without key encipherment", shape: shaped(func(shape *operatorHierarchyShape) {
			shape.issuerUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
		})},
		{name: "issuing CA inside its guard band", shape: shaped(func(shape *operatorHierarchyShape) { shape.issuerLifetime = 29 * 24 * time.Hour })},
	} {
		t.Run(test.name, func(t *testing.T) {
			hierarchy := newOperatorHierarchy(t, issuerKey, test.shape)
			root, chain := hierarchy.root, supplied(hierarchy)
			if test.root != nil {
				root = test.root(hierarchy)
			}
			if test.chain != nil {
				chain = test.chain(hierarchy)
			}
			authority, err := LoadAuthority(writeOperatorMaterial(t, hierarchy.issuer, issuerKey, root, chain), "1", &PostgresIdentityStore{})
			if !test.accept {
				if err == nil || authority != nil {
					t.Fatal("runtime material accepted a hierarchy it must refuse")
				}
				return
			}
			if err != nil {
				t.Fatalf("runtime material refused an operator hierarchy: %v", err)
			}
			if !authority.Certificate.Equal(hierarchy.issuer) || !authority.Root.Equal(hierarchy.root) {
				t.Fatal("loaded authority does not hold the supplied issuing CA and root")
			}

			// GetCACert: the issuing certificate first, then the chain up to the
			// root, whatever order the file listed it in.
			want := append(append([]*x509.Certificate{hierarchy.issuer}, hierarchy.intermediates...), hierarchy.root)
			_, got := scepCACertificates(t, authority)
			if len(got) != len(want) {
				t.Fatalf("GetCACert certificates=%d, want %d", len(got), len(want))
			}
			for n := range want {
				if !got[n].Equal(want[n]) {
					t.Fatalf("GetCACert certificate %d is %q, want %q", n, got[n].Subject.CommonName, want[n].Subject.CommonName)
				}
			}

			// An identity issued under the hierarchy renews: the renewal path is
			// the one place a device certificate is verified to the root.
			authority.Revocations = &renewalAuthorizer{}
			request := certificateRequest(t, deviceKey, "operator-hierarchy-device", "")
			identity, err := authority.issue(request)
			if err != nil {
				t.Fatal(err)
			}
			renewal := scepRequest(t, scep.RenewalReq, authority.Certificate, identity, deviceKey, request)
			if signer, err := authority.authorizeRenewal(context.Background(), renewal); err != nil || !signer.Equal(identity) {
				t.Fatalf("renewal under an operator hierarchy refused: %v", err)
			}
		})
	}
}

// Material made by mdm-bootstrap keeps its exact GetCACert answer and its
// four-field file.
func TestBootstrappedHierarchyKeepsGetCACertAndMaterialShape(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "hierarchy")
	if err := BootstrapHierarchy(directory); err != nil {
		t.Fatal(err)
	}
	reference := filepath.Join(directory, "runtime.json")
	authority, err := LoadAuthority(reference, "1", &PostgresIdentityStore{})
	if err != nil {
		t.Fatal(err)
	}
	want, err := scep.DegenerateCertificates([]*x509.Certificate{authority.Certificate, authority.Root})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := scepCACertificates(t, authority); !bytes.Equal(got, want) {
		t.Fatal("GetCACert for bootstrapped material is no longer the issuing certificate then the root")
	}
	raw, err := os.ReadFile(reference) // #nosec G304 -- synthetic material in the test's temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"version", "issuing_certificate_pem", "issuing_private_key_pem", "root_certificate_pem"} {
		if _, present := fields[name]; !present {
			t.Fatalf("bootstrapped material lost %s", name)
		}
	}
	if len(fields) != 4 {
		t.Fatalf("bootstrapped material has %d fields, want the original four", len(fields))
	}
}
