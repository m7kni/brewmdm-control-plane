package oidc

import (
	"errors"
	"testing"
)

func TestValidateDiscoveryRequiresExactIssuerHTTPSCodeAndS256(t *testing.T) {
	t.Parallel()
	valid := DiscoveryDocument{ // #nosec G101 -- the field name contains Token but the value is a public endpoint.
		Issuer:                            "https://issuer.example.test",
		AuthorizationEndpoint:             "https://issuer.example.test/authorize",
		TokenEndpoint:                     "https://issuer.example.test/token",
		JWKSURI:                           "https://issuer.example.test/keys",
		ResponseTypesSupported:            []string{"code"},
		CodeChallengeMethodsSupport:       []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"client_secret_basic"},
	}
	binding := ClientBinding{
		Issuer: valid.Issuer, ClientID: "brewmdm-client",
		RedirectURI: "https://brewmdm.example.test/api/v1/auth/oidc/callback",
	}
	credential := ClientSecretBinding{Reference: "secret://oidc/client", VersionLocator: "version/1"}
	connection, err := validateDiscovery(binding, credential, valid)
	if err != nil {
		t.Fatalf("ValidateDiscovery() error = %v", err)
	}
	if connection.Issuer != valid.Issuer || connection.ClientID != binding.ClientID ||
		connection.ClientSecretReference != credential.Reference || connection.ClientSecretVersionLocator != credential.VersionLocator ||
		connection.AuthorizationEndpoint != valid.AuthorizationEndpoint ||
		connection.TokenEndpointAuthMethod != tokenEndpointAuthClientSecretBasic {
		t.Fatalf("ValidateDiscovery() = %#v", connection)
	}

	for name, mutate := range map[string]func(*DiscoveryDocument){
		"issuer mismatch":     func(document *DiscoveryDocument) { document.Issuer = "https://other.example.test" },
		"HTTP token endpoint": func(document *DiscoveryDocument) { document.TokenEndpoint = "http://issuer.example.test/token" },
		"missing code":        func(document *DiscoveryDocument) { document.ResponseTypesSupported = []string{"id_token"} },
		"missing S256":        func(document *DiscoveryDocument) { document.CodeChallengeMethodsSupport = []string{"plain"} },
		"missing client secret basic": func(document *DiscoveryDocument) {
			document.TokenEndpointAuthMethodsSupported = []string{"client_secret_post"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			document := valid
			mutate(&document)
			if _, err := validateDiscovery(binding, credential, document); !errors.Is(err, ErrConfiguration) {
				t.Fatalf("validateDiscovery() error = %v, want ErrConfiguration", err)
			}
		})
	}
}

func TestValidateDiscoveryAcceptsOmittedOptionalPKCEMetadata(t *testing.T) {
	t.Parallel()
	document := DiscoveryDocument{ // #nosec G101 -- the field name contains Token but the value is a public endpoint.
		Issuer:                            "https://issuer.example.test",
		AuthorizationEndpoint:             "https://issuer.example.test/authorize",
		TokenEndpoint:                     "https://issuer.example.test/token",
		JWKSURI:                           "https://issuer.example.test/keys",
		ResponseTypesSupported:            []string{"code"},
		TokenEndpointAuthMethodsSupported: []string{"client_secret_basic"},
	}
	binding := ClientBinding{
		Issuer: document.Issuer, ClientID: "brewmdm-client",
		RedirectURI: "https://brewmdm.example.test/api/v1/auth/oidc/callback",
	}
	credential := ClientSecretBinding{Reference: "secret://oidc/client", VersionLocator: "version/1"}

	if _, err := validateDiscovery(binding, credential, document); err != nil {
		t.Fatalf("validateDiscovery() error = %v", err)
	}
}
