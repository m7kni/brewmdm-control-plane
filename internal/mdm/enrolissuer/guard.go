package enrolissuer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// The closed outcomes of talking to the operator's CA. A caller only ever
// learns one of these: never a response body, a header or an error string.
const (
	ResultOK         = "ok"
	CodeDNS          = "dns"
	CodeConnect      = "connect"
	CodeTLS          = "tls"
	CodeTimeout      = "timeout"
	CodeHTTPStatus   = "http-status"
	CodeNotSCEP      = "not-scep"
	CodeCapabilities = "capabilities"
	CodeCAUntrusted  = "ca-untrusted"
	CodeRejected     = "rejected"
	CodePending      = "pending"
	CodeBadReply     = "bad-reply"
	CodeLeafKey      = "leaf-key"
	CodeLeafChain    = "leaf-chain"
	CodeLeafValidity = "leaf-validity"
	CodeLeafShape    = "leaf-shape"
)

// Failure is an upstream outcome other than success.
type Failure struct{ Code string }

func (failure *Failure) Error() string { return "enrolment issuer CA: " + failure.Code }

func fail(code string) error { return &Failure{Code: code} }

// forbiddenAddress is the outbound guard. The CA may be on a private network,
// so private ranges are allowed; an address that can only mean this host or
// this link, or no host at all, is not.
func forbiddenAddress(address netip.Addr) bool {
	address = address.Unmap()
	return !address.IsValid() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() ||
		address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsInterfaceLocalMulticast()
}

// guarded applies the guard. Tests reach a synthetic CA on loopback; nothing
// else may.
func guarded(address netip.Addr, allowLoopback bool) bool {
	if allowLoopback && address.Unmap().IsLoopback() {
		return false
	}
	return forbiddenAddress(address)
}

var errGuarded = errors.New("enrolment issuer address is not allowed")

// newHTTPClient builds the only client that talks to an operator's CA. The
// guard runs on the address actually dialled, after name resolution, so a
// name that resolves to a guarded address is refused too. It follows no
// redirect, uses no proxy and bounds the whole exchange.
func newHTTPClient(limits adminapi.EnrolmentIssuerLimits, allowLoopback bool) *http.Client {
	timeout := time.Duration(limits.UpstreamTimeoutSeconds) * time.Second // #nosec G115 -- the limits reader keeps it below MaxInt32.
	dialer := &net.Dialer{Timeout: timeout, Control: func(_, address string, _ syscall.RawConn) error {
		target, err := netip.ParseAddrPort(address)
		if err != nil {
			return errGuarded
		}
		if guarded(target.Addr(), allowLoopback) {
			return errGuarded
		}
		return nil
	}}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		// Telemetry names the CA's host and the status only.
		Transport: obs.OutboundTransport(&http.Transport{
			DialContext: dialer.DialContext,
			// TLS 1.2 stays allowed: the other end is whatever CA the operator
			// already runs, and many of those do not offer TLS 1.3.
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
			MaxIdleConnsPerHost:   int(limits.UpstreamConcurrentRequests), // #nosec G115 -- the limits reader keeps it below MaxInt32.
			DisableCompression:    true,
		}),
	}
}

// transportCode classifies a failed exchange into the closed vocabulary.
func transportCode(err error) string {
	var resolution *net.DNSError
	if errors.As(err, &resolution) {
		return CodeDNS
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &network) && network.Timeout()) {
		return CodeTimeout
	}
	var (
		verification *tls.CertificateVerificationError
		header       tls.RecordHeaderError
		alert        tls.AlertError
		authority    x509.UnknownAuthorityError
		hostname     x509.HostnameError
		certificate  x509.CertificateInvalidError
	)
	if errors.As(err, &verification) || errors.As(err, &header) || errors.As(err, &alert) ||
		errors.As(err, &authority) || errors.As(err, &hostname) || errors.As(err, &certificate) {
		return CodeTLS
	}
	return CodeConnect
}
