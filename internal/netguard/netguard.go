// Package netguard decides which addresses a server-side fetch to a
// customer- or vendor-named URL may connect to. Callers check the address at
// connection, so a name, a redirect or a rebinding resolves to an address this
// package has already judged.
package netguard

import (
	"net"
	"net/netip"
)

// nonPublic are special-purpose ranges that reach a private network, the
// local host or nothing routable, beyond what net.IP's own predicates name.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT shared space
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, including broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64, well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64, local-use prefix
	netip.MustParsePrefix("2002::/16"),       // 6to4, which embeds any IPv4
	netip.MustParsePrefix("2001::/32"),       // Teredo tunneling
	netip.MustParsePrefix("::/96"),           // IPv4-compatible IPv6
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated IPv6
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("100:0:0:1::/64"),  // dummy source addresses (RFC 9780)
}

// Public reports whether ip is a global unicast address outside every private,
// loopback, link-local, multicast, carrier-grade NAT and special-purpose
// range. An IPv4-mapped IPv6 address is judged as its IPv4 address.
func Public(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() || !ip.IsGlobalUnicast() {
		return false
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	for _, prefix := range nonPublic {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}
