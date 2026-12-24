package brewconfiguration

import (
	"net/netip"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestProxyPublicAddressPolicy(t *testing.T) {
	for _, ip := range [][4]byte{
		{0, 1}, {10, 1}, {100, 64}, {100, 127, 255}, {127, 1}, {169, 254}, {172, 16}, {172, 31, 255},
		{192, 0, 0, 9}, {192, 0, 2}, {192, 31, 196}, {192, 52, 193}, {192, 88, 99}, {192, 168}, {192, 175, 48},
		{198, 18}, {198, 19, 255}, {198, 51, 100}, {203, 0, 113}, {224}, {255},
	} {
		if publicAddress(netip.AddrFrom4(ip)) {
			t.Errorf("accepted excluded IPv4 octets %v", ip)
		}
	}
	for _, ip := range [][4]byte{{100, 63}, {100, 128}, {172, 15}, {172, 32}, {192, 0, 1}, {198, 20}, {223, 255}} {
		if !publicAddress(netip.AddrFrom4(ip)) {
			t.Errorf("refused public IPv4 octets %v", ip)
		}
	}
	for _, ip := range []string{"::", "::1", "::ffff:b00:1", "64:ff9b::1", "2001::1", "2001:1ff:ffff::1", "2001:db8::1", "2002::1", "2620:4f:8000::1", "3ffe::1", "3fff:fff::1", "4000::1", "fc00::1", "fe80::1", "ff00::1"} {
		if publicAddress(netip.MustParseAddr(ip)) {
			t.Errorf("accepted excluded IPv6 %s", ip)
		}
	}
	for _, ip := range []string{"2000::1", "2001:200::1", "2620:4f:8001::1", "3fff:1000::1"} {
		if !publicAddress(netip.MustParseAddr(ip)) {
			t.Errorf("refused public IPv6 %s", ip)
		}
	}
}

func TestProxyBypassAndCanonicalDocument(t *testing.T) {
	bypass := ""
	doc := Document{Revision: 1, IssuedAt: "2026-11-26T12:00:00Z", Settings: verifySettings(), Proxy: &protocol.BrewConfigurationProxyV3{NoProxy: &bypass}}
	raw, err := EncodeDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeDocument(raw)
	if err != nil || decoded.Proxy == nil || decoded.Proxy.NoProxy == nil || *decoded.Proxy.NoProxy != "" {
		t.Fatal("explicit empty bypass was lost")
	}
	if _, err = DecodeDocument(append(raw, '\n')); err == nil {
		t.Fatal("accepted non-canonical v3 bytes")
	}
	for _, bypass = range []string{"*", "example.test", "2000::1,::1", "2000::1/64", "2000::1,", "[2000::1]"} {
		if _, err := EncodeDocument(doc); err == nil {
			t.Errorf("accepted bypass %q", bypass)
		}
	}
	doc.Revision = 0
	bypass = ""
	if _, err := EncodeDocument(doc); err == nil {
		t.Fatal("accepted a zero revision proxy")
	}
}
