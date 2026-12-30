package netguard

import (
	"net"
	"testing"
)

func TestPublicRefusesEveryNonPublicRange(t *testing.T) {
	for address, public := range map[string]bool{
		"8.8.8.8": true, "17.253.144.10": true, "2001:4860:4860::8888": true, "203.0.113.10": true,
		"127.0.0.1": false, "::1": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false,
		"10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "fc00::1": false, "fd12::1": false,
		"169.254.169.254": false, "fe80::1": false, "224.0.0.1": false, "ff02::1": false,
		"0.0.0.0": false, "0.1.2.3": false, "::": false, "255.255.255.255": false,
		"100.64.0.1": false, "100.127.255.254": false, "100.128.0.1": true,
		"192.0.0.1": false, "192.0.0.170": false, "198.18.0.1": false, "198.19.255.254": false, "198.20.0.1": true,
		"240.0.0.1": false, "250.1.2.3": false,
		"64:ff9b::7f00:1": false, "64:ff9b::808:808": false, "64:ff9b:1::a00:1": false, "2002:7f00:1::1": false, "2002:808:808::1": false,
		"2001::1": false, "2001:0:4136:e378:8000:63bf:3fff:fdd2": false, "2001:1::1": true,
		"::127.0.0.1": false, "::203.0.113.10": false, "::ffff:203.0.113.10": true,
		"::ffff:0:192.0.2.1": false, "::ffff:0:203.0.113.9": false,
		"fec0::1": false, "feff::1": false,
		"100::1": false, "100:0:0:1::1": false, "100:0:0:1:ffff:ffff:ffff:ffff": false,
	} {
		if got := Public(net.ParseIP(address)); got != public {
			t.Errorf("Public(%s) = %t, want %t", address, got, public)
		}
	}
	if Public(nil) {
		t.Error("Public(nil) = true")
	}
}
