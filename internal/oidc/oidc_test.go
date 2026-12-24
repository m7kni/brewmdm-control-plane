package oidc

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

func TestAuthorizationRequestJSONOmitsBrowserCorrelation(t *testing.T) {
	t.Parallel()
	const browserCorrelation = "browser-correlation-must-remain-cookie-only"
	encoded, err := json.Marshal(AuthorizationRequest{
		URL: "https://issuer.example.test/authorize", BrowserCorrelation: browserCorrelation,
	})
	if err != nil {
		t.Fatalf("marshal AuthorizationRequest: %v", err)
	}
	if bytes.Contains(encoded, []byte(browserCorrelation)) || bytes.Contains(encoded, []byte("BrowserCorrelation")) {
		t.Fatalf("AuthorizationRequest JSON exposed browser correlation: %s", encoded)
	}
}

func TestTokenEndpointAuthenticationMethodIsClosedAndExplicit(t *testing.T) {
	t.Parallel()
	method, ok := parseTokenEndpointAuthMethod("client_secret_basic")
	if !ok || method != tokenEndpointAuthClientSecretBasic {
		t.Fatalf("parseTokenEndpointAuthMethod(client_secret_basic) = %v, %v", method, ok)
	}
	if _, ok := parseTokenEndpointAuthMethod("client_secret_post"); ok {
		t.Fatal("client_secret_post was admitted")
	}
	if _, err := tokenEndpointOAuthAuthStyle(tokenEndpointAuthMethodInvalid); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("zero-value exchange style error = %v, want ErrConfiguration", err)
	}
	if _, err := tokenEndpointOAuthAuthStyle(method); err != nil {
		t.Fatalf("client_secret_basic exchange style error = %v", err)
	}
}

func TestConnectionConfigDigestCoversEveryAuthorityField(t *testing.T) {
	t.Parallel()
	base := Connection{ // #nosec G101 -- values are opaque test locators; no plaintext credential is present.
		Issuer: "https://issuer.example.test", ClientID: "client",
		ClientSecretReference: "secret://oidc/client", ClientSecretVersionLocator: "version/1",
		RedirectURI:             "https://brewmdm.example.test/callback",
		DiscoveryDocumentURI:    "https://issuer.example.test/.well-known/openid-configuration",
		DiscoveryDocumentDigest: [sha256.Size]byte{1},
		AuthorizationEndpoint:   "https://issuer.example.test/authorize",
		TokenEndpoint:           "https://issuer.example.test/token",
		TokenEndpointAuthMethod: tokenEndpointAuthClientSecretBasic,
		JWKSURI:                 "https://issuer.example.test/keys", JITEnabled: true, ConfigRevision: 1,
	}
	digest, err := connectionConfigDigest(base)
	if err != nil {
		t.Fatalf("connectionConfigDigest() error = %v", err)
	}
	mutations := map[string]func(*Connection){
		"revision":               func(connection *Connection) { connection.ConfigRevision++ },
		"issuer":                 func(connection *Connection) { connection.Issuer = "https://other.example.test" },
		"client ID":              func(connection *Connection) { connection.ClientID = "other-client" },
		"secret reference":       func(connection *Connection) { connection.ClientSecretReference = "secret://oidc/other" },
		"secret version":         func(connection *Connection) { connection.ClientSecretVersionLocator = "version/2" },
		"redirect":               func(connection *Connection) { connection.RedirectURI = "https://brewmdm.example.test/other" },
		"discovery URI":          func(connection *Connection) { connection.DiscoveryDocumentURI += "/other" },
		"discovery digest":       func(connection *Connection) { connection.DiscoveryDocumentDigest[0] ^= 0xff },
		"authorization endpoint": func(connection *Connection) { connection.AuthorizationEndpoint += "/other" },
		"token endpoint":         func(connection *Connection) { connection.TokenEndpoint += "/other" },
		"token auth method":      func(connection *Connection) { connection.TokenEndpointAuthMethod = tokenEndpointAuthMethodInvalid },
		"JWKS URI":               func(connection *Connection) { connection.JWKSURI += "/other" },
		"JIT":                    func(connection *Connection) { connection.JITEnabled = false },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := base
			mutate(&changed)
			changedDigest, changedErr := connectionConfigDigest(changed)
			if changedErr == nil && changedDigest == digest {
				t.Fatal("authority change retained the connection config digest")
			}
		})
	}
}

func TestDefaultLimitsProjectsGeneratedWave4OIDCAuthority(t *testing.T) {
	t.Parallel()

	limits := DefaultLimits()
	if limits.StateBytes != int(wave4auth.OIDCV1StateBytes) ||
		limits.NonceBytes != int(wave4auth.OIDCV1NonceBytes) ||
		limits.CodeVerifierMinimumASCIIBytes != int(wave4auth.OIDCV1PkceS256VerifierMinimumAsciiBytes) ||
		limits.CodeVerifierMaximumASCIIBytes != int(wave4auth.OIDCV1PkceS256VerifierMaximumAsciiBytes) ||
		limits.AuthorizationAttemptLifetime != time.Duration(wave4auth.OIDCV1AuthorizationAttemptLifetimeSeconds)*time.Second ||
		limits.AuthorizationCallbackIngressBytes != int(wave4auth.OIDCV1AuthorizationCallbackIngressBytes) ||
		limits.IssuerUTF8Bytes != int(wave4auth.OIDCV1IssuerUTF8Bytes) ||
		limits.ClientIdentifierUTF8Bytes != int(wave4auth.OIDCV1ClientIdentifierUTF8Bytes) ||
		limits.ImmutableSecretReferenceUTF8Bytes != int(wave4auth.OIDCV1ImmutableSecretReferenceUTF8Bytes) ||
		limits.ImmutableSecretVersionUTF8Bytes != int(wave4auth.OIDCV1ImmutableSecretVersionLocatorUTF8Bytes) ||
		limits.AuthorizationAttemptKeyBytes != int(wave4auth.OIDCV1AuthorizationAttemptKeyBytes) ||
		limits.AuthorizationAttemptKeyReferenceUTF8Bytes != int(wave4auth.OIDCV1AuthorizationAttemptKeyReferenceUTF8Bytes) ||
		limits.DiscoveryResponseIngressBytes != int(wave4auth.OIDCV1DiscoveryResponseIngressBytes) ||
		limits.TokenResponseIngressBytes != int(wave4auth.OIDCV1TokenResponseIngressBytes) ||
		limits.JWKSResponseIngressBytes != int(wave4auth.OIDCV1JwksResponseIngressBytes) ||
		limits.JWKSMaximumKeys != int(wave4auth.OIDCV1JwksMaximumKeys) {
		t.Fatalf("DefaultLimits() did not preserve generated Wave 4 OIDC authority: %#v", limits)
	}
	if !limits.Valid() {
		t.Fatalf("DefaultLimits() = %#v, want valid protocol projection", limits)
	}
}

func TestTokenExpiryBoundaryIsStrict(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0).UTC()
	if !strictlyBeforeTokenExpiry(now, now.Add(time.Nanosecond)) {
		t.Fatal("time before expiry was rejected")
	}
	if strictlyBeforeTokenExpiry(now, now) {
		t.Fatal("exact expiry equality was accepted")
	}
	if strictlyBeforeTokenExpiry(now, now.Add(-time.Nanosecond)) {
		t.Fatal("time after expiry was accepted")
	}
}
