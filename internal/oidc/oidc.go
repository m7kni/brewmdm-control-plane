// Package oidc owns provider-neutral OpenID Connect admission. HTTP routing,
// secret resolution, encryption, and session minting remain integration seams.
package oidc

import (
	"crypto/sha256"
	"errors"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

var (
	// ErrUnavailable deliberately merges malformed, replayed, expired, disabled,
	// unknown-identity, and token-validation failures at the public boundary.
	ErrUnavailable = errors.New("oidc authentication is unavailable")
	// ErrConfiguration is for an Owner-only configuration ceremony and must not
	// be exposed through an unauthenticated callback.
	ErrConfiguration = errors.New("oidc configuration is invalid")
	// ErrNotConfigured is safe only on the authenticated Owner configuration
	// surface and lets its read endpoint return an explicit null connection.
	ErrNotConfigured      = errors.New("oidc connection is not configured")
	ErrAdmissionExhausted = errors.New("oidc authorization admission is exhausted")
)

// Connection is the closed, secret-safe representation of the one configured
// OIDC connection. ClientSecretReference is opaque and never a plaintext secret.
type Connection struct {
	Issuer                     string
	ClientID                   string
	ClientSecretReference      string
	ClientSecretVersionLocator string
	RedirectURI                string
	DiscoveryDocumentURI       string
	DiscoveryDocumentDigest    [sha256.Size]byte
	AuthorizationEndpoint      string
	TokenEndpoint              string
	TokenEndpointAuthMethod    TokenEndpointAuthMethod
	JWKSURI                    string
	JITEnabled                 bool
	ConfigRevision             int64
	ConfigDigest               [sha256.Size]byte
}

// TokenEndpointAuthMethod is a closed persisted exchange method. The zero
// value and every method not explicitly admitted here fail closed.
type TokenEndpointAuthMethod uint8

const (
	tokenEndpointAuthMethodInvalid TokenEndpointAuthMethod = iota
	tokenEndpointAuthClientSecretBasic
)

func parseTokenEndpointAuthMethod(value string) (TokenEndpointAuthMethod, bool) {
	if value == "client_secret_basic" {
		return tokenEndpointAuthClientSecretBasic, true
	}
	return tokenEndpointAuthMethodInvalid, false
}

func (method TokenEndpointAuthMethod) databaseValue() (string, bool) {
	if method == tokenEndpointAuthClientSecretBasic {
		return "client_secret_basic", true
	}
	return "", false
}

// Identity is keyed by connection plus the exact verified issuer and subject.
// Email deliberately has no representation in this domain.
type Identity struct {
	Issuer  string
	Subject string
}

// Limits is a narrow projection of protocol-owned OIDC authority. Callers use
// DefaultLimits; the type remains explicit only at the crypto/storage seam.
type Limits struct {
	StateBytes                                int
	NonceBytes                                int
	CodeVerifierMinimumASCIIBytes             int
	CodeVerifierMaximumASCIIBytes             int
	AuthorizationAttemptLifetime              time.Duration
	AuthorizationCallbackIngressBytes         int
	IssuerUTF8Bytes                           int
	ClientIdentifierUTF8Bytes                 int
	ImmutableSecretReferenceUTF8Bytes         int
	ImmutableSecretVersionUTF8Bytes           int
	AuthorizationAttemptKeyBytes              int
	AuthorizationAttemptKeyReferenceUTF8Bytes int
	DiscoveryResponseIngressBytes             int
	TokenResponseIngressBytes                 int
	JWKSResponseIngressBytes                  int
	JWKSMaximumKeys                           int
	ProviderRequestTimeout                    time.Duration
}

// DefaultLimits is the sole OIDC numeric-bound adapter. Every value comes
// directly from oidc-limits.v1.json through generated protocol constants.
func DefaultLimits() Limits {
	return Limits{
		StateBytes:                                int(wave4auth.OIDCV1StateBytes),
		NonceBytes:                                int(wave4auth.OIDCV1NonceBytes),
		CodeVerifierMinimumASCIIBytes:             int(wave4auth.OIDCV1PkceS256VerifierMinimumAsciiBytes),
		CodeVerifierMaximumASCIIBytes:             int(wave4auth.OIDCV1PkceS256VerifierMaximumAsciiBytes),
		AuthorizationAttemptLifetime:              time.Duration(wave4auth.OIDCV1AuthorizationAttemptLifetimeSeconds) * time.Second,
		AuthorizationCallbackIngressBytes:         int(wave4auth.OIDCV1AuthorizationCallbackIngressBytes),
		IssuerUTF8Bytes:                           int(wave4auth.OIDCV1IssuerUTF8Bytes),
		ClientIdentifierUTF8Bytes:                 int(wave4auth.OIDCV1ClientIdentifierUTF8Bytes),
		ImmutableSecretReferenceUTF8Bytes:         int(wave4auth.OIDCV1ImmutableSecretReferenceUTF8Bytes),
		ImmutableSecretVersionUTF8Bytes:           int(wave4auth.OIDCV1ImmutableSecretVersionLocatorUTF8Bytes),
		AuthorizationAttemptKeyBytes:              int(wave4auth.OIDCV1AuthorizationAttemptKeyBytes),
		AuthorizationAttemptKeyReferenceUTF8Bytes: int(wave4auth.OIDCV1AuthorizationAttemptKeyReferenceUTF8Bytes),
		DiscoveryResponseIngressBytes:             int(wave4auth.OIDCV1DiscoveryResponseIngressBytes),
		TokenResponseIngressBytes:                 int(wave4auth.OIDCV1TokenResponseIngressBytes),
		JWKSResponseIngressBytes:                  int(wave4auth.OIDCV1JwksResponseIngressBytes),
		JWKSMaximumKeys:                           int(wave4auth.OIDCV1JwksMaximumKeys),
		ProviderRequestTimeout:                    time.Duration(wave4auth.OIDCV1ProviderRequestTimeoutSeconds) * time.Second,
	}
}

func (limits Limits) Valid() bool {
	return limits.StateBytes > 0 &&
		limits.NonceBytes > 0 &&
		limits.CodeVerifierMinimumASCIIBytes > 0 &&
		limits.CodeVerifierMinimumASCIIBytes <= limits.CodeVerifierMaximumASCIIBytes &&
		limits.AuthorizationAttemptLifetime > 0 &&
		limits.AuthorizationCallbackIngressBytes > 0 && limits.IssuerUTF8Bytes > 0 &&
		limits.ClientIdentifierUTF8Bytes > 0 && limits.ImmutableSecretReferenceUTF8Bytes > 0 &&
		limits.ImmutableSecretVersionUTF8Bytes > 0 && limits.AuthorizationAttemptKeyBytes > 0 &&
		limits.AuthorizationAttemptKeyReferenceUTF8Bytes > 0 && limits.DiscoveryResponseIngressBytes > 0 &&
		limits.TokenResponseIngressBytes > 0 && limits.JWKSResponseIngressBytes > 0 && limits.JWKSMaximumKeys > 0 && limits.ProviderRequestTimeout > 0
}
