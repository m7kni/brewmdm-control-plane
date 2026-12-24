package notification

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"

	"github.com/m7kni/brewmdm-control-plane/internal/netguard"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"net/url"
	"strings"
	"time"
)

var ErrUnsafeDestination = errors.New("notification webhook destination is unsafe")
var ErrReplay = errors.New("notification webhook payload is outside the replay window")

const ReplayWindow = 5 * time.Minute

type WebhookLimits struct {
	MaximumBodyBytes int64
	Timeout          time.Duration
}
type Webhook struct {
	URL string
	Key []byte
	// AllowQuery admits a query string in URL. Only the Teams kind sets it:
	// a Workflows webhook URL carries its signature in the query, so the query
	// is secret and never leaves this package in an error or a log line.
	AllowQuery bool
}
type resolver func(context.Context, string) ([]net.IPAddr, error)
type dialContext func(context.Context, string, string) (net.Conn, error)
type WebhookSender struct {
	limits    WebhookLimits
	allowed   map[string]struct{}
	resolve   resolver
	dial      dialContext
	tlsConfig *tls.Config
}

func NewWebhookSender(limits WebhookLimits, allowedHosts []string, resolve resolver, dial dialContext) (*WebhookSender, error) {
	if limits.MaximumBodyBytes < 1 || limits.Timeout <= 0 || len(allowedHosts) == 0 {
		return nil, errors.New("notification webhook limits and allowlist are required")
	}
	allowed := make(map[string]struct{}, len(allowedHosts))
	for _, host := range allowedHosts {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if host == "" {
			return nil, errors.New("notification host allowlist is invalid")
		}
		allowed[host] = struct{}{}
	}
	if resolve == nil {
		resolve = net.DefaultResolver.LookupIPAddr
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	return &WebhookSender{limits: limits, allowed: allowed, resolve: resolve, dial: dial}, nil
}

func (sender *WebhookSender) Send(ctx context.Context, hook Webhook, body []byte) error {
	if sender == nil || int64(len(body)) > sender.limits.MaximumBodyBytes {
		return errors.New("notification webhook input is invalid")
	}
	target, err := url.Parse(hook.URL)
	if err != nil || target.Scheme != "https" || target.User != nil || target.Hostname() == "" || target.Fragment != "" || (target.RawQuery != "" && !hook.AllowQuery) {
		return ErrUnsafeDestination
	}
	host := strings.ToLower(strings.TrimSuffix(target.Hostname(), "."))
	if _, ok := sender.allowed[host]; !ok {
		return ErrUnsafeDestination
	}
	addresses, err := sender.resolve(ctx, host)
	if err != nil || len(addresses) == 0 {
		return ErrUnsafeDestination
	}
	for _, candidate := range addresses {
		if unsafeIP(candidate.IP) {
			return ErrUnsafeDestination
		}
	}
	port := target.Port()
	if port == "" {
		port = "443"
	}
	connectionAddress := net.JoinHostPort(addresses[0].IP.String(), port)
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: sender.tlsConfig, DialContext: func(callCtx context.Context, network, _ string) (net.Conn, error) {
		return sender.dial(callCtx, network, connectionAddress)
	}}
	client := &http.Client{Transport: obs.OutboundTransport(transport), Timeout: sender.limits.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return ErrUnsafeDestination
	}
	req.Header.Set("Content-Type", "application/json")
	timestamp := time.Now().UTC().Format(time.RFC3339)
	if len(hook.Key) != 0 {
		req.Header.Set("X-BrewMDM-Signature", sender.SignatureAt(timestamp, body, hook.Key))
	}
	req.Header.Set("X-BrewMDM-Timestamp", timestamp)
	response, err := client.Do(req)
	if err != nil {
		return classifyTransportError(err, host)
	}
	// The status settles delivery. Connections are single-use, so draining
	// a slow response would only consume the lease needed for the receipt.
	_ = response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return errors.New("notification webhook redirect refused")
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("notification webhook returned %d", response.StatusCode)
	}
	return nil
}

// ErrTransport matches every TransportError.
var ErrTransport = errors.New("notification webhook transport failure")

// TransportError is a closed classification of a failed delivery attempt. It is
// built from a fixed class and the destination host only. The request URL, its
// query and the underlying error text never enter it: a Teams URL's query is a
// secret, and no filtering of free text can promise to remove it.
type TransportError struct {
	// Class is one of: timeout, canceled, dns, tls, connect, transport.
	Class string
	Host  string
}

func (err *TransportError) Error() string {
	return "deliver notification webhook: " + err.Class + " (" + err.Host + ")"
}

// Is lets callers match ErrTransport, and the context errors the class stands for.
func (err *TransportError) Is(target error) bool {
	switch target {
	case ErrTransport:
		return true
	case context.DeadlineExceeded:
		return err.Class == "timeout"
	case context.Canceled:
		return err.Class == "canceled"
	}
	return false
}

// classifyTransportError maps a client failure to a TransportError. Only the
// error's type is inspected, never its text.
func classifyTransportError(err error, host string) error {
	class := "transport"
	var dnsErr *net.DNSError
	var opErr *net.OpError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	var header tls.RecordHeaderError
	switch {
	case errors.Is(err, context.Canceled):
		class = "canceled"
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		class = "timeout"
	case errors.As(err, &dnsErr):
		class = "dns"
	case errors.As(err, &unknownAuthority), errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &verification), errors.As(err, &header):
		class = "tls"
	case errors.As(err, &opErr) && opErr.Op == "dial":
		class = "connect"
	}
	return &TransportError{Class: class, Host: host}
}

func (sender *WebhookSender) Signature(body, key []byte) string {
	return sender.SignatureAt("", body, key)
}
func (sender *WebhookSender) SignatureAt(timestamp string, body, key []byte) string {
	mac := hmac.New(sha256.New, key)
	if timestamp != "" {
		_, _ = mac.Write([]byte(timestamp))
		_, _ = mac.Write([]byte("\n"))
	}
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookPayload is the receiver-side companion contract. Receivers
// reject timestamps outside ReplayWindow before accepting an otherwise-valid
// signature, so a captured delivery cannot be replayed indefinitely.
func VerifyWebhookPayload(now time.Time, timestamp, signature string, body, key []byte) error {
	stamp, err := time.Parse(time.RFC3339, timestamp)
	if err != nil || stamp.Before(now.Add(-ReplayWindow)) || stamp.After(now.Add(ReplayWindow)) {
		return ErrReplay
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write(body)
	if !hmac.Equal([]byte(signature), []byte(hex.EncodeToString(mac.Sum(nil)))) {
		return ErrUnsafeDestination
	}
	return nil
}

// unsafeIP is every address a webhook may not reach: the one classifier
// server-side fetches share (internal/netguard).
func unsafeIP(ip net.IP) bool { return !netguard.Public(ip) }
