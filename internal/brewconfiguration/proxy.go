package brewconfiguration

import (
	"net/netip"
	"strings"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Match the Mac's HomebrewPublicProxyAddresses policy, including globally
// reachable special-purpose assignments. Do not unmap IPv4 or resolve names.
var proxyExclusions = []netip.Prefix{
	netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 8),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{10}), 8),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64}), 10),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{127}), 8),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{169, 254}), 16),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16}), 12),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192}), 24),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2}), 24),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 31, 196}), 24),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 52, 193}), 24),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 88, 99}), 24),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168}), 16),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 175, 48}), 24),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18}), 15),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100}), 24),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113}), 24),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{224}), 3),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3ffe::/16"), netip.MustParsePrefix("3fff::/20"),
}

var proxyGlobalV6 = netip.MustParsePrefix("2000::/3")

func publicAddress(ip netip.Addr) bool {
	if ip.Zone() != "" || (!ip.Is4() && !proxyGlobalV6.Contains(ip)) {
		return false
	}
	for _, prefix := range proxyExclusions {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// The protocol checks schemes, syntax and port bounds first. Parse only
// literal address:port pairs, without URL normalisation or network access.
func publicProxy(p protocol.BrewConfigurationProxyV3) bool {
	for _, value := range []*string{p.HTTPSProxy, p.HTTPProxy, p.AllProxy} {
		if value == nil {
			continue
		}
		_, authority, _ := strings.Cut(*value, "://")
		pair, err := netip.ParseAddrPort(authority)
		if err != nil || !publicAddress(pair.Addr()) {
			return false
		}
	}
	if p.NoProxy != nil && *p.NoProxy != "" {
		for member := range strings.SplitSeq(*p.NoProxy, ",") {
			ip, err := netip.ParseAddr(member)
			if err != nil || !publicAddress(ip) {
				return false
			}
		}
	}
	return true
}
