package auditstream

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
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Target is where a batch goes.
type Target struct {
	Kind     Kind
	Endpoint string
}

// Sender delivers one batch. A returned error is a *SendError: the closed
// reason, never the destination's words.
type Sender interface {
	Send(ctx context.Context, target Target, secret []byte, records []Record) error
}

// SendError is a failed delivery with its closed reason.
type SendError struct{ Code FailureCode }

func (err *SendError) Error() string { return "audit stream delivery failed: " + string(err.Code) }

func failure(code FailureCode) error { return &SendError{Code: code} }

// NetSender delivers over the network. It resolves the destination itself and
// dials the address it checked, so a name that resolves to a private address
// (unless Settings.AllowPrivateDestinations) or changes between check and
// connect is not followed. Redirects are refused.
type NetSender struct {
	settings  Settings
	resolve   func(context.Context, string) ([]net.IPAddr, error)
	dial      func(context.Context, string, string) (net.Conn, error)
	tlsConfig *tls.Config
	now       func() time.Time

	privatePolicy PrivateDestinationPolicy
}

// PrivateDestinationPolicy says, at the moment of one delivery attempt,
// whether a destination may resolve to a private address. An error is a
// refusal: a policy that cannot be read never widens the sender.
type PrivateDestinationPolicy func(context.Context) (bool, error)

type txContextKey struct{}

// ContextWithTx returns ctx carrying the delivery transaction, so a
// PrivateDestinationPolicy can read through it instead of taking a second
// connection from the pool the transaction already holds.
func ContextWithTx(ctx context.Context, tx pgx.Tx) context.Context {
	return context.WithValue(ctx, txContextKey{}, tx)
}

// TxFromContext returns the delivery transaction a send runs under, if any.
func TxFromContext(ctx context.Context) (pgx.Tx, bool) {
	tx, ok := ctx.Value(txContextKey{}).(pgx.Tx)
	return tx, ok && tx != nil
}

// SenderOption adjusts a NetSender at construction.
type SenderOption func(*NetSender)

// WithPrivateDestinationPolicy makes the sender ask policy on every delivery
// attempt, beside Settings.AllowPrivateDestinations. Loopback, link-local,
// metadata and the other never-allowed ranges are refused whatever it says.
func WithPrivateDestinationPolicy(policy PrivateDestinationPolicy) SenderOption {
	return func(sender *NetSender) { sender.privatePolicy = policy }
}

// WithDialer replaces the network dialer. It exists for composition tests that
// stand a local collector behind an address the sender would otherwise dial.
// Like WithResolver and WithTLSConfig it can undo the destination checks:
// TestAuditStreamTestOptionsHaveNoProductionCaller refuses a production caller.
func WithDialer(dial func(context.Context, string, string) (net.Conn, error)) SenderOption {
	return func(sender *NetSender) { sender.dial = dial }
}

// WithResolver replaces the name resolver (composition tests).
func WithResolver(resolve func(context.Context, string) ([]net.IPAddr, error)) SenderOption {
	return func(sender *NetSender) { sender.resolve = resolve }
}

// WithTLSConfig replaces the TLS client configuration (composition tests).
func WithTLSConfig(config *tls.Config) SenderOption {
	return func(sender *NetSender) { sender.tlsConfig = config }
}

// NewNetSender returns the production sender.
func NewNetSender(settings Settings, options ...SenderOption) *NetSender {
	sender := &NetSender{settings: settings, resolve: net.DefaultResolver.LookupIPAddr, dial: (&net.Dialer{}).DialContext, now: time.Now}
	for _, option := range options {
		option(sender)
	}
	return sender
}

// allowPrivate reads the policy afresh: nothing is cached between attempts.
func (sender *NetSender) allowPrivate(ctx context.Context) bool {
	if sender.settings.AllowPrivateDestinations {
		return true
	}
	if sender.privatePolicy == nil {
		return false
	}
	allowed, err := sender.privatePolicy(ctx)
	return err == nil && allowed
}

// Signature is the lower-case hex HMAC-SHA-256 of "timestamp\nbody" under
// secret, the value of X-BrewMDM-Signature. A receiver recomputes it and
// rejects a stale X-BrewMDM-Timestamp.
func Signature(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (sender *NetSender) Send(ctx context.Context, target Target, secret []byte, records []Record) error {
	if len(records) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, sender.settings.RequestTimeout)
	defer cancel()
	switch target.Kind {
	case KindHTTPS:
		return sender.sendHTTPS(ctx, target.Endpoint, secret, records)
	case KindSyslogTLS:
		return sender.sendSyslog(ctx, target.Endpoint, records)
	}
	return failure(FailureRejected)
}

// safeAddress resolves host and returns the one address to dial.
func (sender *NetSender) safeAddress(ctx context.Context, host string) (net.IP, error) {
	var addresses []net.IPAddr
	if literal := net.ParseIP(host); literal != nil {
		addresses = []net.IPAddr{{IP: literal}}
	} else {
		resolved, err := sender.resolve(ctx, host)
		if err != nil || len(resolved) == 0 {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, failure(FailureTimeout)
			}
			return nil, failure(FailureUnreachable)
		}
		addresses = resolved
	}
	allowPrivate := sender.allowPrivate(ctx)
	for _, candidate := range addresses {
		if refusedAddress(candidate.IP, allowPrivate) {
			return nil, failure(FailureUnsafeDestination)
		}
	}
	return addresses[0].IP, nil
}

// neverAllowedPrefixes are the ranges a destination may never resolve to,
// whatever an Owner allows: this network, loopback, link-local (which holds the
// cloud metadata address) and the cloud metadata addresses that sit in private
// space, benchmarking, documentation and reserved space, multicast, and the
// IPv6 forms that smuggle an IPv4 address past an IPv4-only check
// (IPv4-compatible, NAT64, Teredo and 6to4). The notification webhook sender vets a
// narrower list; this one is the superset.
var neverAllowedPrefixes = parsePrefixes(
	"0.0.0.0/8", "100.100.100.200/32", "127.0.0.0/8", "169.254.0.0/16",
	"192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4",
	"::/96", "::ffff:0:0:0/96", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "100:0:0:1::/64",
	"2001::/32", "2001:db8::/32", "2002::/16",
	"fd00:ec2::/32", "fe80::/10", "fec0::/10", "ff00::/8",
)

// privatePrefixes are the private and shared ranges an Owner may allow an
// internal collector to sit in.
var privatePrefixes = parsePrefixes("10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")

func parsePrefixes(texts ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(texts))
	for _, text := range texts {
		out = append(out, netip.MustParsePrefix(text))
	}
	return out
}

// unsafeIP reports an address refused with private destinations not allowed.
func unsafeIP(ip net.IP) bool { return refusedAddress(ip, false) }

// refusedAddress reports whether a destination address is refused. The
// never-allowed ranges are refused whatever allowPrivate says.
func refusedAddress(ip net.IP, allowPrivate bool) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	address = address.Unmap()
	if address.IsUnspecified() {
		return true
	}
	for _, prefix := range neverAllowedPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	if allowPrivate {
		return false
	}
	for _, prefix := range privatePrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (sender *NetSender) sendHTTPS(ctx context.Context, endpoint string, secret []byte, records []Record) error {
	target, err := url.Parse(endpoint)
	if err != nil || target.Scheme != "https" || target.User != nil || target.Hostname() == "" || target.Fragment != "" || target.RawQuery != "" {
		return failure(FailureUnsafeDestination)
	}
	address, err := sender.safeAddress(ctx, target.Hostname())
	if err != nil {
		return err
	}
	port := target.Port()
	if port == "" {
		port = "443"
	}
	connection := net.JoinHostPort(address.String(), port)
	var body bytes.Buffer
	for _, record := range records {
		body.Write(record.JSON)
		body.WriteByte('\n')
	}
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: sender.tlsConfig, DialContext: func(callCtx context.Context, network, _ string) (net.Conn, error) {
		return sender.dial(callCtx, network, connection)
	}}
	client := &http.Client{Transport: obs.OutboundTransport(transport), Timeout: sender.settings.RequestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body.Bytes()))
	if err != nil {
		return failure(FailureUnsafeDestination)
	}
	timestamp := sender.now().UTC().Format(time.RFC3339)
	request.Header.Set("Content-Type", "application/x-ndjson")
	request.Header.Set("X-BrewMDM-Timestamp", timestamp)
	request.Header.Set("X-BrewMDM-Event-Count", strconv.Itoa(len(records)))
	request.Header.Set("X-BrewMDM-First-Event-Id", records[0].ID)
	request.Header.Set("X-BrewMDM-Last-Event-Id", records[len(records)-1].ID)
	if len(secret) != 0 {
		request.Header.Set("X-BrewMDM-Signature", Signature(secret, timestamp, body.Bytes()))
	}
	response, err := client.Do(request)
	if err != nil {
		return classify(ctx, err)
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode == http.StatusRequestEntityTooLarge {
		return failure(FailureTooLarge)
	}
	if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 {
		// The destination is struggling, not refusing this content.
		return failure(FailureServerError)
	}
	if response.StatusCode == http.StatusBadRequest || response.StatusCode == http.StatusUnsupportedMediaType || response.StatusCode == http.StatusUnprocessableEntity {
		return failure(FailureRefused)
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return failure(FailureRejected)
	}
	return nil
}

func (sender *NetSender) sendSyslog(ctx context.Context, endpoint string, records []Record) error {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || port == "" {
		return failure(FailureUnsafeDestination)
	}
	address, err := sender.safeAddress(ctx, host)
	if err != nil {
		return err
	}
	raw, err := sender.dial(ctx, "tcp", net.JoinHostPort(address.String(), port))
	if err != nil {
		return classify(ctx, err)
	}
	config := sender.tlsConfig.Clone()
	if config == nil {
		config = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if config.ServerName == "" {
		config.ServerName = host
	}
	connection := tls.Client(raw, config)
	defer func() { _ = connection.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	if err := connection.HandshakeContext(ctx); err != nil {
		return classify(ctx, err)
	}
	var frames bytes.Buffer
	for _, record := range records {
		message := SyslogMessage(record)
		_, _ = fmt.Fprintf(&frames, "%d %s", len(message), message)
	}
	if _, err := connection.Write(frames.Bytes()); err != nil {
		return classify(ctx, err)
	}
	return nil
}

// SyslogMessage renders one record as an RFC 5424 message: facility 13 (log
// audit), severity 6 (informational), the event type as MSGID, the redacted
// JSON as the message.
func SyslogMessage(record Record) string {
	msgID := record.EventType
	if msgID == "" || len(msgID) > 32 || strings.ContainsAny(msgID, " \t\r\n") {
		msgID = "-"
	}
	occurred := record.OccurredAt.UTC().Format(time.RFC3339Nano)
	return fmt.Sprintf("<110>1 %s - brewmdm - %s - %s", occurred, msgID, record.JSON)
}

func classify(ctx context.Context, err error) error {
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	var recordHeader tls.RecordHeaderError
	switch {
	case errors.As(err, &unknownAuthority), errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &verification), errors.As(err, &recordHeader):
		return failure(FailureTLS)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded):
		return failure(FailureTimeout)
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return failure(FailureTimeout)
	}
	return failure(FailureUnreachable)
}
