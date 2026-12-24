package oidc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

var ErrProviderResponseTooLarge = errors.New("OIDC provider response exceeds its protocol bound")

type providerTransport struct {
	base       http.RoundTripper
	tokenURI   string
	jwksURI    string
	tokenBytes int
	jwksBytes  int
	maxKeys    int
}

func NewProviderHTTPClient(base http.RoundTripper, connection Connection) (*http.Client, error) {
	if base == nil {
		base = http.DefaultTransport
	}
	if !validPersistedConnectionConfig(connection) {
		return nil, ErrConfiguration
	}
	limits := DefaultLimits()
	return &http.Client{
		Transport: &providerTransport{
			base: obs.OutboundTransport(base), tokenURI: connection.TokenEndpoint, jwksURI: connection.JWKSURI,
			tokenBytes: limits.TokenResponseIngressBytes, jwksBytes: limits.JWKSResponseIngressBytes,
			maxKeys: limits.JWKSMaximumKeys,
		},
		CheckRedirect: rejectProviderRedirect,
	}, nil
}

func (transport *providerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if transport == nil || transport.base == nil || request == nil || request.URL == nil {
		return nil, ErrUnavailable
	}
	var maximum int
	switch {
	case request.Method == http.MethodPost && request.URL.String() == transport.tokenURI:
		maximum = transport.tokenBytes
	case request.Method == http.MethodGet && request.URL.String() == transport.jwksURI:
		maximum = transport.jwksBytes
	default:
		return nil, ErrUnavailable
	}
	response, err := transport.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	if response == nil || response.Body == nil {
		return nil, ErrUnavailable
	}
	if response.ContentLength > int64(maximum) {
		_ = response.Body.Close()
		return nil, ErrProviderResponseTooLarge
	}
	if request.Method == http.MethodGet {
		raw, readErr := readBoundedBody(response.Body, response.ContentLength, maximum)
		_ = response.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		var set struct {
			Keys []json.RawMessage `json:"keys"`
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		if err := decoder.Decode(&set); err != nil || len(set.Keys) == 0 || len(set.Keys) > transport.maxKeys {
			return nil, ErrUnavailable
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return nil, ErrUnavailable
		}
		response.Body = io.NopCloser(bytes.NewReader(raw))
		response.ContentLength = int64(len(raw))
		return response, nil
	}
	response.Body = &boundedReadCloser{body: response.Body, remaining: int64(maximum)}
	return response, nil
}

type boundedReadCloser struct {
	body      io.ReadCloser
	remaining int64
	terminal  error
}

func (reader *boundedReadCloser) Read(buffer []byte) (int, error) {
	if reader.terminal != nil {
		return 0, reader.terminal
	}
	if len(buffer) == 0 {
		return 0, nil
	}
	maximumRead := int64(len(buffer))
	if maximumRead > reader.remaining+1 {
		maximumRead = reader.remaining + 1
	}
	count, err := reader.body.Read(buffer[:maximumRead])
	if int64(count) > reader.remaining {
		allowed := int(reader.remaining)
		reader.remaining = 0
		reader.terminal = ErrProviderResponseTooLarge
		return allowed, ErrProviderResponseTooLarge
	}
	reader.remaining -= int64(count)
	return count, err
}

func (reader *boundedReadCloser) Close() error { return reader.body.Close() }

func readBoundedBody(body io.Reader, contentLength int64, maximum int) ([]byte, error) {
	if body == nil || maximum < 1 || contentLength > int64(maximum) {
		return nil, ErrProviderResponseTooLarge
	}
	raw, err := io.ReadAll(io.LimitReader(body, int64(maximum)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maximum {
		return nil, ErrProviderResponseTooLarge
	}
	return raw, nil
}

func rejectProviderRedirect(_ *http.Request, _ []*http.Request) error {
	return fmt.Errorf("%w: provider redirects are forbidden", ErrUnavailable)
}
