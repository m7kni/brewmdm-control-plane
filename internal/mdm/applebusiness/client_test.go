package applebusiness

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const fixtureBearer = "synthetic.bearer"

var fixtureTime = time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)

type resolveFunc func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error)

func (f resolveFunc) Resolve(ctx context.Context, instance InstanceID, path CredentialPath) (CredentialMaterial, error) {
	return f(ctx, instance, path)
}

func fixtureMaterial(t *testing.T, suffix string) (CredentialMaterial, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate synthetic key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("encode synthetic key")
	}
	return CredentialMaterial{
		Version: "revision-" + suffix, ClientID: "BUSINESSAPI.synthetic-" + suffix, KeyID: "synthetic-key-" + suffix,
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		ExpiresAt:     fixtureTime.AddDate(0, 0, 1),
	}, &key.PublicKey
}

func fixtureClient(t *testing.T, server *httptest.Server, instance InstanceID, path CredentialPath, resolver resolveFunc) *Client {
	t.Helper()
	c, err := NewClient(instance, path, resolver)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the production transport's protocol and connection policy. Change
	// only the dial destination and TLS trust/identity for the fixture.
	transport := c.http.Transport.(*http.Transport)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "example.com"}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		switch address {
		case "account.apple.com:443", "api-business.apple.com:443":
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		default:
			t.Error("client attempted to contact an untrusted endpoint")
			return nil, ErrUpstream
		}
	}
	t.Cleanup(transport.CloseIdleConnections)
	c.now = func() time.Time { return fixtureTime }
	return c
}

func replyJSON(w http.ResponseWriter, payload string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(payload)) // #nosec G705 -- synthetic fixture response, served only to the test client.
}

func verifyExchange(t *testing.T, r *http.Request, material CredentialMaterial, publicKey *ecdsa.PublicKey) string {
	t.Helper()
	if r.Host != "account.apple.com" || r.Method != http.MethodPost || r.URL.Path != "/auth/oauth2/token" || r.URL.RawQuery != "" ||
		r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" || r.ParseForm() != nil {
		t.Error("OAuth exchange did not keep credentials in the form body at the documented endpoint")
		return ""
	}
	if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("scope") != "business.api" || r.PostForm.Get("client_id") != material.ClientID ||
		r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Error("OAuth form did not match Apple's client-credentials exchange")
	}
	parts := strings.Split(r.PostForm.Get("client_assertion"), ".")
	if len(parts) != 3 {
		t.Error("expected a signed compact JWT")
		return ""
	}
	var header struct{ Alg, Kid string }
	var claims struct {
		Iss, Sub, Aud, Jti string
		Iat, Exp           int64
	}
	for i, dest := range []any{&header, &claims} {
		payload, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(payload, dest) != nil {
			t.Error("JWT header or claims did not decode")
			return ""
		}
	}
	if header.Alg != "ES256" || header.Kid != material.KeyID || claims.Iss != material.ClientID || claims.Sub != material.ClientID ||
		claims.Aud != "https://account.apple.com/auth/oauth2/v2/token" || claims.Jti == "" || claims.Iat != fixtureTime.Unix() ||
		claims.Exp <= claims.Iat || claims.Exp >= fixtureTime.AddDate(0, 0, 180).Unix() {
		t.Error("JWT did not contain Apple's documented ES256 header and claims")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || len(sig) != 64 || !ecdsa.Verify(publicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("invalid ES256 signature")
	}
	return claims.Jti
}

func TestAuthenticatedOrgDeviceRead(t *testing.T) {
	testAuthenticatedOrgDeviceRead(t, false)
}

func testAuthenticatedOrgDeviceRead(t *testing.T, offerHTTP2 bool) {
	t.Helper()
	material, publicKey := fixtureMaterial(t, "a")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if offerHTTP2 && r.Proto != "HTTP/1.1" {
			t.Error("credential-bearing traffic must use HTTP/1.1 even when the server offers HTTP/2")
		}
		switch r.URL.Path {
		case "/auth/oauth2/token":
			verifyExchange(t, r, material, publicKey)
			replyJSON(w, `{"access_token":"synthetic.bearer","token_type":"Bearer","scope":"business.api","expires_in":3600}`)
		case "/v1/orgDevices":
			if r.Host != "api-business.apple.com" || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+fixtureBearer {
				t.Error("expected bearer only on the Apple Business resource read")
			}
			// Exercise explicitly returned optional attributes, not the list query.
			// https://developer.apple.com/documentation/applebusinessapi/orgdevice/attributes-data.dictionary
			replyJSON(w, `{"data":[{"type":"orgDevices","id":"device-a","attributes":{"serialNumber":"serial-a","productFamily":"Mac","isMdmMigrationCapable":true,"mdmMigrationStatus":"STARTED","mdmMigrationDeadlineDateTime":"2026-01-02T12:00:00Z"}}]}`)
		default:
			t.Error("unexpected request")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	server.EnableHTTP2 = offerHTTP2
	server.StartTLS()
	t.Cleanup(server.Close)
	c := fixtureClient(t, server, "instance-a", "custody/a", func(_ context.Context, instance InstanceID, path CredentialPath) (CredentialMaterial, error) {
		if instance != "instance-a" || path != "custody/a" {
			t.Error("resolver did not receive the exact instance and path")
		}
		return material, nil
	})
	page, err := c.ListOrgDevices(t.Context(), PageCursor{})
	if err != nil || len(page.Devices) != 1 {
		t.Fatalf("expected one authenticated org device observation, got %d, error %v", len(page.Devices), err)
	}
	d := page.Devices[0]
	if d.Ref.ID() != "device-a" || d.SerialNumber != "serial-a" || d.ProductFamily != "Mac" || !d.ObservedAt.Equal(fixtureTime) ||
		d.MigrationCapable == nil || !*d.MigrationCapable || d.MigrationStatus != MigrationStarted || d.MigrationDeadline == nil ||
		!d.MigrationDeadline.Equal(fixtureTime.AddDate(0, 0, 1)) || page.Next.HasNext() {
		t.Fatal("incorrect typed device observation")
	}
}
