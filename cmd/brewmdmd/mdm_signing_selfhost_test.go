package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/micromdm/plist"
)

// A self-hoster's own signing service, saved as the endpoint before the first
// request, takes push onboarding from start to an active certificate. The
// default service is never contacted.
func TestMDMPushOnboardingOwnSigningService(t *testing.T) {
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	bearer, err := (fixtureMDMSigningBearer{}).Bearer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reference := filepath.Join(t.TempDir(), "bearer")
	if err := os.WriteFile(reference, []byte(bearer), 0o600); err != nil {
		t.Fatal(err)
	}

	// One throwaway key plays both the vendor that signs the request and the
	// issuer that returns the push certificate.
	vendorKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	vendorTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic vendor"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	vendorDER, err := x509.CreateCertificate(rand.Reader, vendorTemplate, vendorTemplate, &vendorKey.PublicKey, vendorKey)
	if err != nil {
		t.Fatal(err)
	}
	vendor, err := x509.ParseCertificate(vendorDER)
	if err != nil {
		t.Fatal(err)
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: vendorDER}))
	signed := 0
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/sign" || r.Header.Get("Content-Type") != "application/pkcs10" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+bearer {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, onboarding.MaxCSRBytes+1))
		if err != nil || len(body) > onboarding.MaxCSRBytes {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		request, err := x509.ParseCertificateRequest(body)
		if err != nil || request.CheckSignature() != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(body)
		signature, err := rsa.SignPKCS1v15(rand.Reader, vendorKey, crypto.SHA256, sum[:])
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		artifact, err := plist.Marshal(map[string]string{
			"PushCertRequestCSR":       base64.StdEncoding.EncodeToString(body),
			"PushCertSignature":        base64.StdEncoding.EncodeToString(signature),
			"PushCertCertificateChain": chain,
		})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		signed++
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString(artifact))
	}))
	t.Cleanup(service.Close)
	endpoint := service.URL + "/sign"
	serviceURL, err := url.Parse(service.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Every outbound call reaches the fixture identity provider or the
	// self-hosted service. Anything else, the default endpoint included, fails.
	transport := http.DefaultTransport
	http.DefaultTransport = catalogueTransport(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Scheme+"://"+r.URL.Host == idp.server.URL:
			return idp.server.Client().Transport.RoundTrip(r)
		case r.URL.Host == serviceURL.Host:
			return service.Client().Transport.RoundTrip(r)
		default:
			t.Error("an outbound call left for a destination other than the configured service")
			return nil, io.ErrUnexpectedEOF
		}
	})
	t.Cleanup(func() { http.DefaultTransport = transport })

	environment := servingEnvironment(idp.server.URL)
	fixtureConfig, err := config.LoadOperational(environmentLookup(environment))
	if err != nil {
		t.Fatal(err)
	}
	instance := oidcOnlyInstance(ctx, t, h)
	material := fixtureConfig.DEKWrappingKey()
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: fixtureConfig.DEKWrappingKeyVersion, Material: material})
	clear(material)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	console := startFirstOwnerConsole(ctx, t, h, idp, environment, func(routes *httpapi.RouterConfig) {
		process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{SigningBearerReference: reference}}
		_, wizard, err := newMDMConsoleRuntime(process, pool, envelope, routes.BrowserSessions, nil)
		if err != nil {
			t.Fatal(err)
		}
		routes.MDMOnboarding = wizard
	})
	owner := console.signIn(oidcOnlySubject)
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	save := `{"expectedRevision":0,"value":"` + endpoint + `"}`
	if status := console.call(owner, http.MethodPut, "/api/v1/settings/runtime/mdm.push.signingEndpoint", save, nil); status != http.StatusOK {
		t.Fatalf("save the signing endpoint = %d", status)
	}

	start := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+"/api/v1/mdm/onboarding/start", strings.NewReader("{}"))
	start.Header.Set("Content-Type", "application/json")
	start.Header.Set("Origin", firstOwnerOrigin)
	start.Header.Set("Sec-Fetch-Site", "same-origin")
	start.Header.Set("Sec-Fetch-Mode", "cors")
	start.Header.Set("Idempotency-Key", "synthetic-own-signing-service")
	start.Header.Set("X-CSRF-Token", owner.csrf.Value)
	start.AddCookie(owner.csrf)
	start.AddCookie(owner.session)
	started := console.record(start)
	var pending struct {
		ID            string `json:"id"`
		SignedRequest string `json:"signedRequest"`
	}
	if started.Code != http.StatusOK || json.Unmarshal(started.Body.Bytes(), &pending) != nil || pending.SignedRequest == "" || signed != 1 {
		t.Fatalf("start = %d with %d signings, want an upload file from one signing", started.Code, signed)
	}

	var csrDER []byte
	if err := pool.QueryRow(ctx, `SELECT csr_der FROM mdm_push_onboarding_sessions WHERE onboarding_id=$1`, pending.ID).Scan(&csrDER); err != nil {
		t.Fatal(err)
	}
	request, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	const topic = "com.apple.mgmt.synthetic-own-signing-service"
	push := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "synthetic push", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: topic}}},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	pushDER, err := x509.CreateCertificate(rand.Reader, push, vendor, request.PublicKey, vendorKey)
	if err != nil {
		t.Fatal(err)
	}
	upload := `{"certificate":"` + base64.StdEncoding.EncodeToString(pushDER) + `","accountHint":"synthetic account"}`
	if status := console.call(owner, http.MethodPost, "/api/v1/mdm/onboarding/"+pending.ID+"/certificate", upload, nil); status != http.StatusNoContent {
		t.Fatalf("upload the push certificate = %d", status)
	}
	var setup onboarding.Status
	if status := console.call(owner, http.MethodGet, "/api/v1/mdm/onboarding/status", "", &setup); status != http.StatusOK {
		t.Fatalf("read onboarding status = %d", status)
	}
	if setup.Pending || setup.Certificate == nil || setup.Certificate.Status != "active" || setup.Certificate.Topic != topic {
		t.Fatal("push onboarding did not end with an active certificate and nothing pending")
	}
}
