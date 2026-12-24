package enrol

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/smallstep/scep"
)

func TestRuntimeMaterialOfflineLoadDoesNotAuthorizeSCEP(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "hierarchy")
	if err := BootstrapHierarchy(directory); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		store *PostgresIdentityStore
	}{
		{"bare", &PostgresIdentityStore{}}, {"legacy-constructor", NewPostgresIdentityStore(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority, err := LoadAuthority(filepath.Join(directory, "runtime.json"), "1", tc.store)
			if err != nil {
				t.Fatalf("offline material resolution: %v", err)
			}
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			challenge := strings.Repeat("a", 43)
			csr := certificateRequest(t, key, "offline-client", challenge)
			self := selfSignedCertificate(t, time.Now(), key, "offline-client")
			// A real trusted renewal request must still reach the nil-pool store
			// refusal. This certificate is fixture crypto, not persisted issuance.
			issued, err := authority.issue(csr)
			if err != nil {
				t.Fatal(err)
			}
			for _, request := range []struct {
				kind   scep.MessageType
				signer *x509.Certificate
				status int
			}{
				{scep.PKCSReq, self, http.StatusServiceUnavailable},
				{scep.RenewalReq, issued, http.StatusForbidden},
			} {
				raw := scepRequest(t, request.kind, authority.Certificate, request.signer, key, csr)
				response := httptest.NewRecorder()
				authority.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(raw)))
				if response.Code != request.status || response.Header().Get("Content-Type") == "application/x-pki-message" {
					t.Fatalf("offline store granted SCEP: kind=%s status=%d content-type=%s", request.kind, response.Code, response.Header().Get("Content-Type"))
				}
			}
		})
	}
}

func TestRuntimeMaterialRejectsIncompleteADEGraphBeforeIO(t *testing.T) {
	for _, store := range []*PostgresIdentityStore{
		nil, {core: &adebridge.BridgeCore{}}, {pool: &pgxpool.Pool{}, preparation: &ade.CredentialPreparation{}}, {pool: &pgxpool.Pool{}, owner: &PostgresIdentityStore{}},
	} {
		if authority, err := LoadAuthority(filepath.Join(t.TempDir(), "absent.json"), "1", store); err == nil || authority != nil || err.Error() != "SCEP identity store unavailable" {
			t.Fatalf("incomplete ADE graph reached material I/O: %v", err)
		}
	}
}

func TestBootstrapHierarchySupportsSCEPTransport(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "hierarchy")
	if err := BootstrapHierarchy(directory); err != nil {
		t.Fatal(err)
	}
	authority, err := LoadAuthority(filepath.Join(directory, "runtime.json"), "1", &PostgresIdentityStore{})
	if err != nil {
		t.Fatal(err)
	}
	// RFC 8894 section 2.1.2 requires both usages when the issuer signs
	// responses and decrypts requests. Apple rejects GetCACert without them.
	want := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign
	if authority.Certificate.KeyUsage&want != want {
		t.Fatalf("bootstrapped issuer cannot sign and decrypt SCEP messages: key usage %v", authority.Certificate.KeyUsage)
	}
}

func TestRuntimeMaterialRejectsMissingSCEPKeyUsage(t *testing.T) {
	for _, test := range []struct {
		name  string
		usage x509.KeyUsage
		valid bool
	}{
		{"signing and encryption", x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, true},
		{"missing encryption", x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, false},
		{"missing signing", x509.KeyUsageCertSign | x509.KeyUsageKeyEncipherment, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			authority := hierarchyFixtureWithUsage(t, 1, test.usage)
			private, err := x509.MarshalPKCS8PrivateKey(authority.Key)
			if err != nil {
				t.Fatal(err)
			}
			material := RuntimeMaterial{Version: "1", IssuingCertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Certificate.Raw})), RootCertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Root.Raw})), IssuingPrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))}
			raw, err := json.Marshal(material)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "runtime.json")
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, err = LoadAuthority(file, "1", &PostgresIdentityStore{})
			if test.valid {
				if err != nil {
					t.Fatalf("valid transport certificate rejected: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "key usage") {
				t.Fatalf("missing SCEP usage must produce a key usage error, got %v", err)
			}
		})
	}
}

func TestRuntimeMaterialRefusesVersionKeyAndRootConfusion(t *testing.T) {
	authority := hierarchyFixture(t, 1)
	private, err := x509.MarshalPKCS8PrivateKey(authority.Key)
	if err != nil {
		t.Fatal(err)
	}
	material := RuntimeMaterial{Version: "1", IssuingCertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Certificate.Raw})), RootCertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Root.Raw})), IssuingPrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))}
	file := filepath.Join(t.TempDir(), "runtime.json")
	write := func(material RuntimeMaterial) {
		t.Helper()
		raw, err := json.Marshal(material)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(material)
	if _, err := LoadAuthority(file, "1", nil); err == nil {
		t.Fatal("nil identity store accepted")
	}
	store := &PostgresIdentityStore{}
	if _, err := LoadAuthority(file, "1", store); err != nil {
		t.Fatalf("valid hierarchy: %v", err)
	}
	if _, err := LoadAuthority(file, "2", store); err == nil {
		t.Fatal("version mismatch accepted")
	}
	wrongRoot := material
	wrongRoot.RootCertificatePEM = material.IssuingCertificatePEM
	write(wrongRoot)
	if _, err := LoadAuthority(file, "1", store); err == nil {
		t.Fatal("issuer accepted as root")
	}
	write(material)
	// #nosec G302 -- deliberately public permissions exercise the custody refusal.
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthority(file, "1", store); err == nil {
		t.Fatal("public private-key file accepted")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(material)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw[:len(raw)-1], []byte(",\"root_private_key_pem\":\"refused\"}")...)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthority(file, "1", store); err == nil {
		t.Fatal("runtime material accepted offline root key field")
	}
}
