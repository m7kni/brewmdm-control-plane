package signingendpoint_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/micromdm/plist"
)

// These tests check a push certificate signing service against the contract in
// docs/guide/self-hosting/signing-service.md. With no endpoint set they run
// against a built-in reference service, so the suite itself stays proven.
const (
	endpointEnv   = "BREWMDM_SIGNING_CONFORMANCE_ENDPOINT"
	bearerFileEnv = "BREWMDM_SIGNING_CONFORMANCE_BEARER_FILE" // #nosec G101 -- an environment variable name, not a credential.
	caFileEnv     = "BREWMDM_SIGNING_CONFORMANCE_CA_FILE"

	referenceBearer = "bmv1.22222222-2222-4222-8222-222222222222.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" // #nosec G101 -- a synthetic value for the built-in reference service.
	// Well formed, but no service issued it.
	unknownBearer = "bmv1.33333333-3333-4333-8333-333333333333.CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC" // #nosec G101 -- a synthetic value no service issued.
)

type bearerValue string

func (value bearerValue) Bearer(context.Context) (string, error) { return string(value), nil }

type target struct {
	endpoint string
	client   *http.Client
	bearer   string
}

func resolveTarget(t *testing.T) target {
	t.Helper()
	endpoint := os.Getenv(endpointEnv)
	if endpoint == "" {
		return referenceTarget(t)
	}
	bearerFile := os.Getenv(bearerFileEnv)
	if bearerFile == "" {
		t.Fatalf("%s must name the file that holds a bearer the service issued", bearerFileEnv)
	}
	raw, err := os.ReadFile(bearerFile) // #nosec G304 G703 -- operator-chosen path for a local conformance run.
	if err != nil {
		t.Fatalf("read bearer file: %v", err)
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if caFile := os.Getenv(caFileEnv); caFile != "" {
		authority, err := os.ReadFile(caFile) // #nosec G304 G703 -- operator-chosen path for a local conformance run.
		if err != nil {
			t.Fatalf("read CA file: %v", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(authority) {
			t.Fatalf("%s holds no PEM certificate", caFileEnv)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return target{endpoint: endpoint, client: &http.Client{Transport: transport, Timeout: 30 * time.Second}, bearer: string(raw)}
}

// referenceTarget is a minimal service that follows the contract, with a
// throwaway vendor certificate generated for the run.
func referenceTarget(t *testing.T) target {
	t.Helper()
	vendorKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Reference vendor signing certificate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &vendorKey.PublicKey, vendorKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/sign" {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		if request.Header.Get("Authorization") != "Bearer "+referenceBearer {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(request.Body, onboarding.MaxCSRBytes+1))
		if err != nil || len(body) > onboarding.MaxCSRBytes || request.Header.Get("Content-Type") != "application/pkcs10" {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(body)
		if err != nil || csr.CheckSignature() != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(body)
		signature, err := rsa.SignPKCS1v15(rand.Reader, vendorKey, crypto.SHA256, sum[:])
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		artifact, err := plist.Marshal(map[string]string{
			"PushCertRequestCSR":       base64.StdEncoding.EncodeToString(body),
			"PushCertSignature":        base64.StdEncoding.EncodeToString(signature),
			"PushCertCertificateChain": chain,
		})
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", "text/plain")
		_, _ = writer.Write([]byte(base64.StdEncoding.EncodeToString(artifact)))
	}))
	t.Cleanup(server.Close)
	return target{endpoint: server.URL + "/sign", client: server.Client(), bearer: referenceBearer}
}

func newCSR(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "signing-conformance"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

// post sends one raw call and reports only the status. It never follows a redirect.
func (tg target) post(t *testing.T, authorization string, body []byte) int {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tg.endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/pkcs10")
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	client := *tg.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("call the signing endpoint: %v", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
	return response.StatusCode
}

func TestSignReturnsVerifiablePortalArtifact(t *testing.T) {
	tg := resolveTarget(t)
	client, err := onboarding.NewSigningClient(tg.endpoint, tg.client, bearerValue(tg.bearer))
	if err != nil {
		t.Fatalf("the endpoint must be an exact HTTPS URL with the path /sign: %v", err)
	}
	csr := newCSR(t)
	body, err := client.Sign(t.Context(), csr)
	if err != nil {
		t.Fatalf("the control plane's signing client refused the service: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(string(body))
	if err != nil {
		t.Fatal(err)
	}
	var artifact struct {
		Signature string `plist:"PushCertSignature"`
		Chain     string `plist:"PushCertCertificateChain"`
	}
	if err := plist.Unmarshal(raw, &artifact); err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.DecodeString(artifact.Signature)
	if err != nil {
		t.Fatal(err)
	}
	var certificates []*x509.Certificate
	for rest := []byte(artifact.Chain); ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if block.Type != "CERTIFICATE" || err != nil {
			t.Fatal("the chain holds a block that is not a PEM certificate")
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		t.Fatal("PushCertCertificateChain holds no PEM certificate")
	}
	vendorKey, ok := certificates[0].PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("the first certificate of the chain must be the vendor certificate with an RSA key")
	}
	sum := sha256.Sum256(csr)
	if err := rsa.VerifyPKCS1v15(vendorKey, crypto.SHA256, sum[:], signature); err != nil {
		t.Fatalf("the signature does not verify against the vendor certificate with SHA256 and RSA over the CSR: %v", err)
	}
}

func TestSignRefusesMissingAndUnknownBearer(t *testing.T) {
	tg := resolveTarget(t)
	csr := newCSR(t)
	for name, authorization := range map[string]string{"no credential": "", "unknown bearer": "Bearer " + unknownBearer} {
		t.Run(name, func(t *testing.T) {
			if status := tg.post(t, authorization, csr); status != http.StatusUnauthorized && status != http.StatusForbidden {
				t.Fatalf("status = %d, want 401 or 403", status)
			}
		})
	}
}

func TestSignDoesNotSignBodyThatIsNotACSR(t *testing.T) {
	tg := resolveTarget(t)
	if status := tg.post(t, "Bearer "+strings.TrimSpace(tg.bearer), []byte("not a certificate signing request")); status == http.StatusOK {
		t.Fatal("the service answered 200 to a body that is not a CSR")
	}
}
