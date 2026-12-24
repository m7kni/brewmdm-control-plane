package applebusiness

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness/businesslimits"
)

const (
	// Apple shows this POST endpoint separately from the v2 JWT audience.
	tokenURL          = "https://account.apple.com/auth/oauth2/token" // #nosec G101 -- public Apple endpoint, not a credential.
	assertionAudience = "https://account.apple.com/auth/oauth2/v2/token"
	businessOrigin    = "https://api-business.apple.com"
	orgDevicesPath    = "/v1/orgDevices"
)

// limits are the shared bounds from apple-business-limits.v1.json, the only
// source of any numeric bound in this integration.
var limits = businesslimits.Current()

// Client binds a trusted instance and credential path and keeps its bearer
// private. Use NewClient; do not copy a Client after construction.
type Client struct {
	instance InstanceID
	path     CredentialPath
	resolver CredentialResolver
	http     *http.Client
	now      func() time.Time

	// Serialise exchanges, not resource reads. Only the holder can touch cached.
	authGate chan struct{}
	cached   *accessToken
}

// NewClient binds the calling instance to a trusted resolver path. It does
// not resolve credentials or make requests until a read is invoked.
func NewClient(instance InstanceID, path CredentialPath, resolver CredentialResolver) (*Client, error) {
	return NewClientWithTransport(instance, path, resolver, nil)
}

// NewClientWithTransport uses the usual endpoints and credential checks with a
// fixture transport. Production passes nil to retain the private transport.
func NewClientWithTransport(instance InstanceID, path CredentialPath, resolver CredentialResolver, transport http.RoundTripper) (*Client, error) {
	if instance == "" || path == "" || resolver == nil {
		return nil, ErrInvalidInput
	}
	timeout := time.Duration(limits.RequestTimeoutSeconds) * time.Second
	// HTTP/2 diagnostics can log credentials from headers and frames.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	if transport == nil {
		// No ambient proxy. Normal TLS trust applies.
		transport = &http.Transport{
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
			Protocols:   protocols,
			// A reused HTTP/1 connection can trigger a transparent retry
			// with the same credentials, without consulting the resolver.
			DisableKeepAlives: true,
		}
	}
	return &Client{
		instance: instance,
		path:     path,
		resolver: resolver,
		http: &http.Client{
			Transport:     transport,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now:      time.Now,
		authGate: make(chan struct{}, 1),
	}, nil
}

// Format keeps all private client state out of diagnostic output.
func (*Client) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[apple business client]") }

func (c *Client) requestJSON(req *http.Request, limit int64, dest any) error {
	return c.requestJSONStatus(req, http.StatusOK, limit, dest)
}

// Retain the status of a bad read request without using Apple's error body.
// It still classifies as an upstream failure.
var errReadBadRequest = fmt.Errorf("%w: bad read request", ErrUpstream)

// requestJSONStatus accepts only the one success status. For a submitted
// activity (201) Apple's 400, 409 and 422 are definite refusals.
func (c *Client) requestJSONStatus(req *http.Request, success int, limit int64, dest any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return safeFailure(req.Context(), ErrUpstream)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == success:
	case success == http.StatusCreated && resp.StatusCode == http.StatusConflict:
		return ErrConflict
	case success == http.StatusCreated && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity):
		return ErrRejected
	case req.Method == http.MethodGet && resp.StatusCode == http.StatusBadRequest:
		return errReadBadRequest
	default:
		return statusFailure(resp.StatusCode)
	}
	contentType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || (contentType != "application/json" && contentType != "application/vnd.api+json") || resp.ContentLength > limit {
		return ErrInvalidResponse
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return safeFailure(req.Context(), ErrInvalidResponse)
	}
	if int64(len(body)) > limit || json.Unmarshal(body, dest) != nil {
		return ErrInvalidResponse
	}
	return nil
}

func statusFailure(status int) error {
	switch status {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusTooManyRequests:
		return ErrRateLimited
	default:
		return ErrUpstream
	}
}

func safeFailure(ctx context.Context, fallback error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fallback
}
