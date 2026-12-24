// Package onboarding coordinates an instance-local Apple push certificate ceremony.
package onboarding

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/signingendpoint"
)

const (
	MaxCSRBytes           = 16 * 1024
	MaxSignedRequestBytes = 64 * 1024
)

var (
	ErrSigningUnavailable           = errors.New("push certificate signing service is unavailable")
	ErrSigningCredentialUnavailable = errors.New("push certificate signing credential is unavailable")
	ErrSigningCredentialRefused     = errors.New("push certificate signing credential was refused")
	ErrInvalidSignedRequest         = errors.New("push certificate signing response is invalid")
)

// CustomerBearer resolves the deployment-configured customer credential. It is
// separate from instance push-key custody and never persists through this package.
type CustomerBearer interface {
	Bearer(context.Context) (string, error)
}

// SigningClient sends only a DER CSR to the selected signing route.
type SigningClient struct {
	fixedEndpoint string
	liveEndpoint  func(context.Context) (string, error)
	client        *http.Client
	bearer        CustomerBearer
}

func NewSigningClient(endpoint string, client *http.Client, bearer CustomerBearer) (*SigningClient, error) {
	if !signingendpoint.Valid(endpoint) {
		return nil, errors.New("signing endpoint must be an exact HTTPS /sign URL")
	}
	signer, err := NewLiveSigningClient(func(context.Context) (string, error) { return endpoint, nil }, client, bearer)
	if err != nil {
		return nil, err
	}
	signer.fixedEndpoint = endpoint
	return signer, nil
}

// NewLiveSigningClient resolves the destination once per signing attempt,
// before it reads the bearer. A failed read never falls back to another host.
func NewLiveSigningClient(endpoint func(context.Context) (string, error), client *http.Client, bearer CustomerBearer) (*SigningClient, error) {
	if endpoint == nil || client == nil || bearer == nil {
		return nil, errors.New("signing client dependencies are required")
	}
	withoutRedirects := *client
	if withoutRedirects.Timeout <= 0 || withoutRedirects.Timeout > 30*time.Second {
		withoutRedirects.Timeout = 30 * time.Second
	}
	withoutRedirects.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &SigningClient{liveEndpoint: endpoint, client: &withoutRedirects, bearer: bearer}, nil
}

// Sign returns the portal upload artifact after proving that its embedded CSR
// exactly matches the bytes supplied to the signer.
func (client *SigningClient) Sign(ctx context.Context, csrDER []byte) ([]byte, error) {
	if client == nil || client.liveEndpoint == nil || client.client == nil || client.bearer == nil || len(csrDER) == 0 || len(csrDER) > MaxCSRBytes {
		return nil, ErrSigningUnavailable
	}
	endpoint, err := client.liveEndpoint(ctx)
	if err != nil || !signingendpoint.Valid(endpoint) {
		return nil, ErrSigningUnavailable
	}
	bearer, err := client.bearer.Bearer(ctx)
	if err != nil || !validBearer(bearer) {
		return nil, ErrSigningCredentialUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(csrDER))
	if err != nil {
		return nil, ErrSigningUnavailable
	}
	request.Header.Set("Content-Type", "application/pkcs10")
	request.Header.Set("Authorization", "Bearer "+bearer)
	response, err := client.client.Do(request)
	if err != nil {
		return nil, ErrSigningUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, ErrSigningCredentialRefused
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return nil, ErrSigningUnavailable
	case http.StatusOK:
		if response.Header.Get("Content-Type") != "text/plain" {
			return nil, ErrInvalidSignedRequest
		}
	default:
		return nil, ErrInvalidSignedRequest
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, MaxSignedRequestBytes+1))
	if readErr != nil || len(body) > MaxSignedRequestBytes || !validSignedRequest(body, csrDER) {
		return nil, ErrInvalidSignedRequest
	}
	return body, nil
}

func validBearer(value string) bool {
	if !strings.HasPrefix(value, "bmv1.") || strings.ContainsAny(value, "\r\n") {
		return false
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 || len(parts[2]) != 43 {
		return false
	}
	_, err := canonicalid.Read(parts[1])
	if err != nil {
		return false
	}
	// The Worker is the authorization authority. The client only excludes
	// accidental whitespace and malformed transport input here.
	decoded, err := base64.RawURLEncoding.DecodeString(parts[2])
	return err == nil && len(decoded) == 32
}

func validSignedRequest(body, wantCSR []byte) bool {
	if len(body) == 0 || bytes.ContainsAny(body, "\r\n") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(string(body))
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != string(body) {
		return false
	}
	var artifact struct {
		CSR       string `plist:"PushCertRequestCSR"`
		Signature string `plist:"PushCertSignature"`
		Chain     string `plist:"PushCertCertificateChain"`
	}
	if err := plist.Unmarshal(decoded, &artifact); err != nil || artifact.Chain == "" {
		return false
	}
	csr, csrErr := base64.StdEncoding.DecodeString(artifact.CSR)
	signature, signatureErr := base64.StdEncoding.DecodeString(artifact.Signature)
	if csrErr != nil || signatureErr != nil || !bytes.Equal(csr, wantCSR) || len(signature) == 0 || base64.StdEncoding.EncodeToString(csr) != artifact.CSR || base64.StdEncoding.EncodeToString(signature) != artifact.Signature {
		return false
	}
	// Reject a shape that merely happens to decode into the struct while
	// omitting or adding portal-signing fields.
	var fields map[string]any
	if err := plist.Unmarshal(decoded, &fields); err != nil || len(fields) != 3 {
		return false
	}
	for _, key := range []string{"PushCertRequestCSR", "PushCertSignature", "PushCertCertificateChain"} {
		if _, ok := fields[key]; !ok {
			return false
		}
	}
	return true
}

func (client *SigningClient) String() string {
	if client == nil {
		return ""
	}
	return client.fixedEndpoint
}
