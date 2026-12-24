package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/smallstep/scep"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey/suppliedkeytest"
)

// The public device routes read a signature before they know who sent it. Each
// refuses a key that no device uses instead of working through a verification.
func TestDeviceRoutesRefuseOversizedKeysWithoutVerifying(t *testing.T) {
	h, _, _, _ := hostRenewalFixture(t)
	t.Setenv("BREWMDM_MDM_DEVICE_ORIGIN", splitDeviceOrigin)
	routes := mountTokenRoutes(t, h)
	signed := suppliedkeytest.SignedMessage(t, suppliedkeytest.WideBits)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enveloped, err := scep.NewCSRRequest(suppliedkeytest.Request(t, suppliedkeytest.NarrowerBits), &scep.PKIMessage{
		MessageType: scep.PKCSReq, Recipients: []*x509.Certificate{routes.authority.Certificate}, SignerCert: namedSigner(t, key, "Fixture signer"), SignerKey: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	device := func(path string) *http.Request {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPut, routes.origin+path, strings.NewReader("fixture"))
		request.Header.Set("Mdm-Signature", base64.StdEncoding.EncodeToString(signed))
		return request
	}
	post := func(path, contentType string, body []byte) *http.Request {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, routes.origin+path, bytes.NewReader(body))
		request.Header.Set("Content-Type", contentType)
		return request
	}
	for _, test := range []struct {
		name    string
		request *http.Request
	}{
		{"check-in", device(mdm.CheckInPath)},
		{"connect", device(mdm.ConnectPath)},
		{"SCEP signer", post("/mdm/v1/scep?operation=PKIOperation", "application/x-pki-message", suppliedkeytest.SignedMessage(t, suppliedkeytest.NarrowerBits))},
		{"SCEP request key", post("/mdm/v1/scep?operation=PKIOperation", "application/x-pki-message", enveloped.Raw)},
		{"ACME account", post("/mdm/v1/acme/new-account", "application/jose+json", oversizedAccount(t, routes.origin+"/mdm/v1/acme/new-account"))},
		{"service ACME account", post(enrol.ServiceACMEPath+"new-account", "application/jose+json", oversizedAccount(t, routes.origin+enrol.ServiceACMEPath+"new-account"))},
		{"ADE issuers", post("/mdm/v1/ade/enroll", "application/pkcs7-signature", suppliedkeytest.SignedChain(t))},
	} {
		t.Run(test.name, func(t *testing.T) {
			started := time.Now()
			response := routes.serve(test.request)
			if elapsed := time.Since(started); elapsed > suppliedkeytest.Budget {
				t.Errorf("refusal took %s, want under %s: the oversized key was used", elapsed.Round(time.Millisecond), suppliedkeytest.Budget)
			}
			if response.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", response.Code)
			}
			if strings.Contains(test.name, "ACME") && !strings.Contains(response.Body.String(), "badPublicKey") {
				t.Errorf("problem = %s, want badPublicKey", response.Body)
			}
		})
	}

	// The same routes still take the keys devices have.
	if status := routes.requestCertificate(t, key, scep.PKCSReq, "Fixture device", "unknown"); status != http.StatusForbidden {
		t.Errorf("SCEP with an RSA 2048 key and an unknown challenge = HTTP %d, want 403", status)
	}
	newACMEClient(t, routes, "/mdm/v1/acme/")
}

// A signed message has a shallow structure of a few hundred elements. Each
// public device route refuses any other before it reads the message.
func TestDeviceRoutesBoundMessageStructure(t *testing.T) {
	h, _, _, _ := hostRenewalFixture(t)
	t.Setenv("BREWMDM_MDM_DEVICE_ORIGIN", splitDeviceOrigin)
	routes := mountTokenRoutes(t, h)
	const largest = 49152
	send := func(body []byte) *httptest.ResponseRecorder {
		return routes.serve(httptest.NewRequestWithContext(t.Context(), http.MethodPost, routes.origin+"/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(body)))
	}
	if response := send(make([]byte, largest+1)); response.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("SCEP body over the limit = HTTP %d, want 413", response.Code)
	}
	expect := func(name string, serve func() *httptest.ResponseRecorder) {
		t.Run(name, func(t *testing.T) {
			suppliedkeytest.CheckQuick(t, func() {
				if response := serve(); response.Code != http.StatusBadRequest {
					t.Errorf("status = %d, want 400", response.Code)
				}
			})
		})
	}
	for shape, body := range suppliedkeytest.Structures(largest) {
		for _, path := range []string{mdm.CheckInPath, mdm.ConnectPath} {
			expect(path+" "+shape, func() *httptest.ResponseRecorder {
				request := httptest.NewRequestWithContext(t.Context(), http.MethodPut, routes.origin+path, strings.NewReader("fixture"))
				request.Header.Set("Mdm-Signature", base64.StdEncoding.EncodeToString(body))
				return routes.serve(request)
			})
		}
		expect("SCEP message "+shape, func() *httptest.ResponseRecorder { return send(body) })
	}
	for shape, content := range suppliedkeytest.Structures(largest - 2048) {
		envelope := suppliedkeytest.Envelope(t, content)
		if len(envelope) > largest {
			t.Fatalf("fixture is %d bytes, over the request limit", len(envelope))
		}
		expect("SCEP envelope "+shape, func() *httptest.ResponseRecorder { return send(envelope) })
	}
}

// oversizedAccount is an account registration whose embedded key has a larger
// exponent than the server takes. The JWS library itself refuses only a wide
// modulus, so this one reaches the server's own check.
func oversizedAccount(t *testing.T, target string) []byte {
	t.Helper()
	const bits = 2048
	header, err := json.Marshal(map[string]any{
		"alg": "RS256", "nonce": "fixture", "url": target, "jwk": jose.JSONWebKey{Key: suppliedkeytest.Key(t, bits)},
	})
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, bits/8)
	signature[len(signature)-1] = 2
	encode := base64.RawURLEncoding.EncodeToString
	body, err := json.Marshal(map[string]string{"protected": encode(header), "payload": encode([]byte("{}")), "signature": encode(signature)})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// The server reads more header than any device or browser sends, and no more.
func TestHTTPServerBoundsRequestHeaders(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	router.Get("/fixture", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	server, err := newHTTPServer(config.Config{}, "", router, httpapi.DeviceHostGateObservability{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	for size, want := range map[int]int{48 << 10: http.StatusNoContent, 128 << 10: http.StatusRequestHeaderFieldsTooLarge} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+listener.Addr().String()+"/fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Mdm-Signature", strings.Repeat("A", size))
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != want {
			t.Errorf("%d bytes of header = HTTP %d, want %d", size, response.StatusCode, want)
		}
	}
}
