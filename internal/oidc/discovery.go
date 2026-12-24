package oidc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// DiscoveryDocument is the minimum discovery projection needed for an
// authorization-code + PKCE S256 client.
type DiscoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	CodeChallengeMethodsSupport       []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

// ClientSecretBinding carries only opaque immutable custody coordinates.
type ClientSecretBinding struct {
	Reference      string
	VersionLocator string
}

// DiscoveryAcquirer is the only production constructor for provider endpoint
// authority. It derives the OIDC Discovery URL from the exact issuer, rejects
// every redirect, bounds ingress before decoding, and records raw-document
// provenance in the returned connection.
type DiscoveryAcquirer struct{ client *http.Client }

func NewDiscoveryAcquirer(client *http.Client) *DiscoveryAcquirer {
	if client == nil {
		return &DiscoveryAcquirer{}
	}
	owned := *client
	owned.Transport = obs.OutboundTransport(owned.Transport)
	owned.CheckRedirect = rejectProviderRedirect
	return &DiscoveryAcquirer{client: &owned}
}

func (acquirer *DiscoveryAcquirer) Acquire(ctx context.Context, binding ClientBinding, credential ClientSecretBinding, jitEnabled bool) (Connection, error) {
	if acquirer == nil || acquirer.client == nil || ctx == nil || !validBinding(binding) || !validClientSecretBinding(credential) {
		return Connection{}, ErrConfiguration
	}
	discoveryURI, err := issuerDiscoveryURL(binding.Issuer)
	if err != nil {
		return Connection{}, ErrConfiguration
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURI, nil)
	if err != nil {
		return Connection{}, ErrConfiguration
	}
	request.Header.Set("Accept", "application/json")
	response, err := acquirer.client.Do(request)
	if err != nil {
		return Connection{}, ErrConfiguration
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return Connection{}, ErrConfiguration
	}
	raw, err := readBoundedBody(response.Body, response.ContentLength, DefaultLimits().DiscoveryResponseIngressBytes)
	if err != nil {
		return Connection{}, ErrConfiguration
	}
	var document DiscoveryDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&document); err != nil {
		return Connection{}, ErrConfiguration
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Connection{}, ErrConfiguration
	}
	connection, err := validateDiscovery(binding, credential, document)
	if err != nil {
		return Connection{}, err
	}
	connection.DiscoveryDocumentURI = discoveryURI
	connection.DiscoveryDocumentDigest = sha256.Sum256(raw)
	connection.JITEnabled = jitEnabled
	connection.ConfigRevision = 1
	digest, err := connectionConfigDigest(connection)
	if err != nil {
		return Connection{}, ErrConfiguration
	}
	connection.ConfigDigest = digest
	return connection, nil
}

func validateDiscovery(binding ClientBinding, credential ClientSecretBinding, document DiscoveryDocument) (Connection, error) {
	if !validBinding(binding) || !validClientSecretBinding(credential) || binding.Issuer != document.Issuer {
		return Connection{}, ErrConfiguration
	}
	if !exactHTTPSURL(document.AuthorizationEndpoint) || !exactHTTPSURL(document.TokenEndpoint) || !exactHTTPSURL(document.JWKSURI) {
		return Connection{}, ErrConfiguration
	}
	if !slices.Contains(document.ResponseTypesSupported, "code") ||
		(document.CodeChallengeMethodsSupport != nil &&
			!slices.Contains(document.CodeChallengeMethodsSupport, "S256")) ||
		!slices.Contains(document.TokenEndpointAuthMethodsSupported, "client_secret_basic") {
		return Connection{}, ErrConfiguration
	}
	return Connection{
		Issuer: binding.Issuer, ClientID: binding.ClientID,
		ClientSecretReference: credential.Reference, ClientSecretVersionLocator: credential.VersionLocator,
		RedirectURI: binding.RedirectURI, AuthorizationEndpoint: document.AuthorizationEndpoint,
		TokenEndpoint: document.TokenEndpoint, TokenEndpointAuthMethod: tokenEndpointAuthClientSecretBasic,
		JWKSURI: document.JWKSURI,
	}, nil
}

func issuerDiscoveryURL(issuer string) (string, error) {
	if !validIssuer(issuer) {
		return "", ErrConfiguration
	}
	parsed, _ := url.Parse(issuer)
	parsed.Path = strings.TrimSuffix(parsed.Path, "/") + "/.well-known/openid-configuration"
	return parsed.String(), nil
}

func validIssuer(value string) bool {
	limits := DefaultLimits()
	if value == "" || !utf8.ValidString(value) || len(value) > limits.IssuerUTF8Bytes || strings.TrimSpace(value) != value {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Port() == "443" {
		return false
	}
	if parsed.Host != strings.ToLower(parsed.Host) || parsed.Path != path.Clean(parsed.Path) && parsed.Path != "" || parsed.String() != value {
		return false
	}
	return true
}

func exactHTTPSURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == "" && parsed.String() == value
}

func validDiscoveryProvenance(connection Connection) bool {
	expected, err := issuerDiscoveryURL(connection.Issuer)
	return err == nil && connection.DiscoveryDocumentURI == expected && connection.DiscoveryDocumentDigest != ([sha256.Size]byte{})
}
