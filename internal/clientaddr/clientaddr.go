// Package clientaddr finds the address of the client behind a request, so that
// limits on anonymous routes count each client and not the proxy in front.
package clientaddr

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Proxies is the trusted-proxy contract of a deployment: the networks its
// proxies connect from, and the header in which they name the client. The zero
// value trusts no proxy.
type Proxies struct {
	networks []netip.Prefix
	header   string
}

// Parse reads the two settings, which are set together or not at all. Each
// network is a CIDR prefix; one that covers every address is refused.
func Parse(networks, header string) (Proxies, error) {
	if networks == "" && header == "" {
		return Proxies{}, nil
	}
	if networks == "" || header == "" {
		return Proxies{}, errors.New("trusted proxy networks and client address header are set together")
	}
	// A token of RFC 9110 that a header name can be.
	if strings.Trim(header, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
		return Proxies{}, errors.New("client address header is not a header name")
	}
	proxies := Proxies{header: header}
	for _, value := range strings.Split(networks, ",") {
		network, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || network.Bits() == 0 || network != network.Masked() || network.Addr().Is4In6() {
			return Proxies{}, errors.New("trusted proxy network is not a canonical CIDR prefix")
		}
		proxies.networks = append(proxies.networks, network)
	}
	return proxies, nil
}

func (p Proxies) trusts(address netip.Addr) bool {
	for _, network := range p.networks {
		if network.Contains(address) {
			return true
		}
	}
	return false
}

// client reads the client a trusted proxy names. A proxy appends to the header,
// so it is read from the right, past the deployment's own proxies. Anything
// further left is what the client sent and is never used.
func (p Proxies) client(r *http.Request) (netip.Addr, bool) {
	peer, ok := address(r.RemoteAddr)
	if !ok || !p.trusts(peer) {
		return netip.Addr{}, false
	}
	values := strings.Split(strings.Join(r.Header.Values(p.header), ","), ",")
	for i := len(values) - 1; i >= 0; i-- {
		named, err := netip.ParseAddr(strings.TrimSpace(values[i]))
		if err != nil || named.Zone() != "" {
			break
		}
		if named = named.Unmap(); !p.trusts(named) {
			return named, true
		}
	}
	return netip.Addr{}, false
}

type sourceKey struct{}

// Compose puts the client a trusted proxy names in place of the peer address,
// and records the source that limits count. A header from any other peer
// changes nothing.
func (p Proxies) Compose(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote := r.RemoteAddr
		if client, ok := p.client(r); ok {
			remote = net.JoinHostPort(client.String(), "0")
		}
		ctx := r.Context()
		if source, ok := Public(remote); ok {
			ctx = context.WithValue(ctx, sourceKey{}, source)
		}
		r = r.WithContext(ctx)
		r.RemoteAddr = remote
		next.ServeHTTP(w, r)
	})
}

// Source is the client that limits count for this request, when it is known.
func Source(ctx context.Context) (netip.Addr, bool) {
	source, ok := ctx.Value(sourceKey{}).(netip.Addr)
	return source, ok
}

func address(remote string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	parsed, err := netip.ParseAddr(host)
	return parsed.Unmap(), err == nil
}

// carrierGradeNAT is shared address space (RFC 6598): many clients, one peer.
var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

// Public returns the address only when it is globally routable, because that is
// the one case where it names one client and not a proxy or a shared network.
func Public(remote string) (netip.Addr, bool) {
	parsed, ok := address(remote)
	if !ok || !parsed.IsGlobalUnicast() || parsed.IsPrivate() || carrierGradeNAT.Contains(parsed) {
		return netip.Addr{}, false
	}
	return parsed, true
}

// Key groups IPv6 by the /64 one subscriber normally holds.
func Key(source netip.Addr) string {
	if source.Is6() {
		if prefix, err := source.WithZone("").Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return source.String()
}
