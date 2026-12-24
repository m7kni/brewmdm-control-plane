package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIssuerDiscoveryURLFollowsOIDCDiscovery(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		issuer string
		want   string
		ok     bool
	}{
		"host":         {issuer: "https://issuer.example.test", want: "https://issuer.example.test/.well-known/openid-configuration", ok: true},
		"root":         {issuer: "https://issuer.example.test/", want: "https://issuer.example.test/.well-known/openid-configuration", ok: true},
		"Entra path":   {issuer: "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0", want: "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0/.well-known/openid-configuration", ok: true},
		"query alias":  {issuer: "https://issuer.example.test/tenant?alias=1"},
		"fragment":     {issuer: "https://issuer.example.test/tenant#fragment"},
		"userinfo":     {issuer: "https://user@issuer.example.test/tenant"},
		"HTTP":         {issuer: "http://issuer.example.test/tenant"},
		"dot segment":  {issuer: "https://issuer.example.test/a/../tenant"},
		"default port": {issuer: "https://issuer.example.test:443/tenant"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := issuerDiscoveryURL(test.issuer)
			if test.ok && (err != nil || got != test.want) {
				t.Fatalf("issuerDiscoveryURL(%q) = %q, %v; want %q", test.issuer, got, err, test.want)
			}
			if !test.ok && !errors.Is(err, ErrConfiguration) {
				t.Fatalf("issuerDiscoveryURL(%q) error = %v, want ErrConfiguration", test.issuer, err)
			}
		})
	}
}

func TestDiscoveryAcquirerUsesExactDerivedURLRejectsRedirectAndRecordsDigest(t *testing.T) {
	t.Parallel()

	var issuer string
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.RequestURI() != "/tenant/v2.0/.well-known/openid-configuration" {
			t.Errorf("discovery request = %s %s", request.Method, request.URL.RequestURI())
			http.Error(writer, "unexpected request", http.StatusNotFound)
			return
		}
		document := DiscoveryDocument{
			Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize",
			TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys",
			ResponseTypesSupported: []string{"code"}, CodeChallengeMethodsSupport: []string{"S256"},
			TokenEndpointAuthMethodsSupported: []string{"client_secret_basic"},
		}
		_ = json.NewEncoder(writer).Encode(document)
	}))
	defer server.Close()
	issuer = server.URL + "/tenant/v2.0"

	acquirer := NewDiscoveryAcquirer(server.Client())
	connection, err := acquirer.Acquire(context.Background(), ClientBinding{
		Issuer: issuer, ClientID: "brewmdm-client", RedirectURI: "https://brewmdm.example.test/api/v1/auth/oidc/callback",
	}, ClientSecretBinding{Reference: "secret://oidc/primary", VersionLocator: "version/1"}, true)
	if err != nil {
		t.Fatalf("Acquire() error = %v", err)
	}
	if connection.DiscoveryDocumentURI != server.URL+"/tenant/v2.0/.well-known/openid-configuration" ||
		connection.DiscoveryDocumentDigest == ([32]byte{}) || !connection.JITEnabled || !validPersistedConnectionConfig(connection) {
		t.Fatalf("Acquire() = %#v, want durable issuer-derived provenance", connection)
	}

	redirect := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, server.URL+"/tenant/v2.0/.well-known/openid-configuration", http.StatusFound)
	}))
	defer redirect.Close()
	if _, err := NewDiscoveryAcquirer(redirect.Client()).Acquire(context.Background(), ClientBinding{
		Issuer: redirect.URL, ClientID: "brewmdm-client", RedirectURI: "https://brewmdm.example.test/callback",
	}, ClientSecretBinding{Reference: "secret://oidc/primary", VersionLocator: "version/1"}, false); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("redirected Acquire() error = %v, want ErrConfiguration", err)
	}
}

func TestImmutableCustodyReferencesAndAttestationFailClosed(t *testing.T) {
	t.Parallel()

	valid := ClientSecretBinding{Reference: "secret://oidc/primary-1", VersionLocator: "version/12"}
	for _, invalid := range []ClientSecretBinding{
		{Reference: "plaintext-secret", VersionLocator: "version/1"},
		{Reference: "secret://oidc/primary?value=leak", VersionLocator: "version/1"},
		{Reference: "secret://oidc/primary", VersionLocator: "latest"},
		{Reference: "secret://oidc/primary", VersionLocator: "version/01"},
		{Reference: "secret://oidc/primary", VersionLocator: "version/0"},
	} {
		if validClientSecretBinding(invalid) {
			t.Fatalf("validClientSecretBinding(%#v) = true", invalid)
		}
	}
	if !validClientSecretBinding(valid) {
		t.Fatalf("validClientSecretBinding(%#v) = false", valid)
	}

	resolver, err := NewStaticClientSecretResolver(valid, []byte("resolved-secret"))
	if err != nil {
		t.Fatalf("NewStaticClientSecretResolver() error = %v", err)
	}
	resolved, err := resolver.ResolveOIDCClientSecret(context.Background(), valid.Reference, valid.VersionLocator)
	if err != nil || resolved.Reference != valid.Reference || resolved.VersionLocator != valid.VersionLocator || !bytes.Equal(resolved.Material, []byte("resolved-secret")) {
		t.Fatalf("ResolveOIDCClientSecret() = %#v, %v", resolved, err)
	}
	resolved.Material[0] ^= 0xff
	again, err := resolver.ResolveOIDCClientSecret(context.Background(), valid.Reference, valid.VersionLocator)
	if err != nil || bytes.Equal(resolved.Material, again.Material) {
		t.Fatal("secret resolver returned mutable custody storage")
	}
	if _, err := resolver.ResolveOIDCClientSecret(context.Background(), valid.Reference, "version/13"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("version substitution error = %v, want ErrUnavailable", err)
	}
	if _, err := resolveClientSecret(context.Background(), substitutingClientSecretResolver{}, valid); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("resolver attestation substitution error = %v, want ErrUnavailable", err)
	}
}

func TestAttemptKeyCustodyIsOpaqueVersionedAndOwned(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{0x42}, DefaultLimits().AuthorizationAttemptKeyBytes)
	custody, err := NewStaticAttemptKeyCustody("attempt-key://oidc/primary/version/7", key)
	if err != nil {
		t.Fatalf("NewStaticAttemptKeyCustody() error = %v", err)
	}
	key[0] ^= 0xff
	resolved, err := custody.ResolveOIDCAttemptKey(context.Background(), "attempt-key://oidc/primary/version/7")
	if err != nil || len(resolved.Material) != DefaultLimits().AuthorizationAttemptKeyBytes || resolved.Material[0] != 0x42 {
		t.Fatalf("ResolveOIDCAttemptKey() = %#v, %v", resolved, err)
	}
	if _, err := custody.ResolveOIDCAttemptKey(context.Background(), "attempt-key://oidc/primary/version/latest"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("attempt-key alias error = %v, want ErrUnavailable", err)
	}
}

func TestBoundedProviderTransportRejectsUnexpectedEndpointsAndOversizeBodies(t *testing.T) {
	t.Parallel()

	connection := testConnectionForAdapter(t)
	base := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		bodyBytes := DefaultLimits().TokenResponseIngressBytes + 1
		return &http.Response{
			StatusCode: http.StatusOK, Header: make(http.Header), Request: request,
			Body: io.NopCloser(strings.NewReader(strings.Repeat("x", bodyBytes))),
		}, nil
	})
	client, err := NewProviderHTTPClient(base, connection)
	if err != nil {
		t.Fatalf("NewProviderHTTPClient() error = %v", err)
	}
	request, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, connection.TokenEndpoint, strings.NewReader("code=one"))
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("bounded token request error = %v", err)
	}
	_, err = io.ReadAll(response.Body)
	_ = response.Body.Close()
	if !errors.Is(err, ErrProviderResponseTooLarge) {
		t.Fatalf("oversize response read error = %v, want ErrProviderResponseTooLarge", err)
	}

	unexpected, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, connection.AuthorizationEndpoint, nil)
	unexpectedResponse, err := client.Do(unexpected)
	if unexpectedResponse != nil {
		_ = unexpectedResponse.Body.Close()
	}
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unexpected endpoint error = %v, want ErrUnavailable", err)
	}
}

func TestProviderIngressAndJWKSCountBoundariesAreClosed(t *testing.T) {
	t.Parallel()

	limits := DefaultLimits()
	for name, maximum := range map[string]int{
		"discovery": limits.DiscoveryResponseIngressBytes,
		"token":     limits.TokenResponseIngressBytes,
		"JWKS":      limits.JWKSResponseIngressBytes,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if raw, err := readBoundedBody(strings.NewReader(strings.Repeat("x", maximum)), int64(maximum), maximum); err != nil || len(raw) != maximum {
				t.Fatalf("exact boundary read = %d, %v; want %d", len(raw), err, maximum)
			}
			if _, err := readBoundedBody(strings.NewReader(strings.Repeat("x", maximum+1)), -1, maximum); !errors.Is(err, ErrProviderResponseTooLarge) {
				t.Fatalf("boundary + 1 error = %v, want ErrProviderResponseTooLarge", err)
			}
		})
	}

	connection := testConnectionForAdapter(t)
	for name, count := range map[string]int{"maximum": limits.JWKSMaximumKeys, "maximum plus one": limits.JWKSMaximumKeys + 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			keys := make([]json.RawMessage, count)
			for index := range keys {
				keys[index] = json.RawMessage(`{"kty":"RSA","n":"AQAB","e":"AQAB"}`)
			}
			body, err := json.Marshal(map[string]any{"keys": keys})
			if err != nil {
				t.Fatalf("marshal JWKS: %v", err)
			}
			base := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: request, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}, nil
			})
			client, err := NewProviderHTTPClient(base, connection)
			if err != nil {
				t.Fatalf("NewProviderHTTPClient() error = %v", err)
			}
			request, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, connection.JWKSURI, nil)
			response, err := client.Do(request)
			if count <= limits.JWKSMaximumKeys {
				if err != nil {
					t.Fatalf("maximum-key JWKS error = %v", err)
				}
				_ = response.Body.Close()
			} else if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("maximum + 1 JWKS error = %v, want ErrUnavailable", err)
			}
		})
	}
}

func testConnectionForAdapter(t *testing.T) Connection {
	t.Helper()
	connection := Connection{ // #nosec G101 -- these are opaque test custody locators, not credential material.
		Issuer: "https://issuer.example.test", ClientID: "client",
		ClientSecretReference: "secret://oidc/primary", ClientSecretVersionLocator: "version/1",
		RedirectURI:             "https://brewmdm.example.test/callback",
		DiscoveryDocumentURI:    "https://issuer.example.test/.well-known/openid-configuration",
		DiscoveryDocumentDigest: [32]byte{1},
		AuthorizationEndpoint:   "https://issuer.example.test/authorize", TokenEndpoint: "https://issuer.example.test/token",
		TokenEndpointAuthMethod: tokenEndpointAuthClientSecretBasic, JWKSURI: "https://issuer.example.test/keys", ConfigRevision: 1,
	}
	digest, err := connectionConfigDigest(connection)
	if err != nil {
		t.Fatalf("connectionConfigDigest() error = %v", err)
	}
	connection.ConfigDigest = digest
	return connection
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type substitutingClientSecretResolver struct{}

func (substitutingClientSecretResolver) ResolveOIDCClientSecret(context.Context, string, string) (ResolvedClientSecret, error) {
	return ResolvedClientSecret{Reference: "secret://oidc/substituted", VersionLocator: "version/1", Material: []byte("must-not-be-used")}, nil
}
