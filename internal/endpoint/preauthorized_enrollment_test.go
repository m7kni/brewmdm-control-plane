package endpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"
)

func TestPreauthorizedEnrollmentLookupMACIsVersionedAndDomainSeparated(t *testing.T) {
	key := bytes.Repeat([]byte{0x41}, sha256.Size)
	capability := bytes.Repeat([]byte{0x52}, sha256.Size)
	mac := PreauthorizedEnrollmentLookupMAC(key, 7, capability)
	if len(mac) != sha256.Size {
		t.Fatalf("lookup MAC length = %d, want %d", len(mac), sha256.Size)
	}
	if bytes.Equal(mac, capability) || base64.RawURLEncoding.EncodeToString(mac) == base64.RawURLEncoding.EncodeToString(capability) {
		t.Fatal("lookup MAC retained reversible capability material")
	}
	if bytes.Equal(mac, PreauthorizedEnrollmentLookupMAC(key, 8, capability)) {
		t.Fatal("lookup key version did not separate MACs")
	}
	if bytes.Equal(mac, PreauthorizedEnrollmentLookupMAC(append([]byte(nil), key[:31]...), 7, capability)) {
		t.Fatal("key material did not affect lookup MAC")
	}
	mutated := append([]byte(nil), capability...)
	mutated[0]++
	if bytes.Equal(mac, PreauthorizedEnrollmentLookupMAC(key, 7, mutated)) {
		t.Fatal("capability material did not affect lookup MAC")
	}
	for _, invalid := range []struct {
		name string
		key  []byte
		ver  uint16
		cap  []byte
	}{
		{name: "empty key", key: nil, ver: 7, cap: capability},
		{name: "zero version", key: key, ver: 0, cap: capability},
		{name: "short capability", key: key, ver: 7, cap: capability[:31]},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			if got := PreauthorizedEnrollmentLookupMAC(invalid.key, invalid.ver, invalid.cap); got != nil {
				t.Fatalf("invalid lookup MAC = %x, want nil", got)
			}
		})
	}
}

func TestPreauthorizedEnrollmentRequestBoundsAreClosed(t *testing.T) {
	now := timeForPreauthorizedEnrollmentTest()
	group := "11111111-1111-4111-8111-111111111111"
	valid := PreauthorizedEnrollmentMintRequest{
		Count: 1, EndpointUpdateVariant: "test", TargetGroupID: group,
		ExpiresAt: now.Add(24 * 60 * 60 * 1000 * 1000 * 1000),
	}
	if !validPreauthorizedEnrollmentMintRequest(valid) {
		t.Fatal("valid mint request rejected")
	}
	for _, platform := range []string{"macos", "linux"} {
		named := valid
		named.Platform = platform
		if !validPreauthorizedEnrollmentMintRequest(named) {
			t.Fatalf("%s mint request rejected", platform)
		}
	}
	unicodePlacement := "Ā"
	valid.Placement = &unicodePlacement
	if !validPreauthorizedEnrollmentMintRequest(valid) {
		t.Fatal("valid UTF-8 placement rejected")
	}
	for _, candidate := range []struct {
		name string
		edit func(*PreauthorizedEnrollmentMintRequest)
	}{
		{name: "zero count", edit: func(request *PreauthorizedEnrollmentMintRequest) { request.Count = 0 }},
		{name: "over count", edit: func(request *PreauthorizedEnrollmentMintRequest) {
			request.Count = PreauthorizedEnrollmentMaximumCount + 1
		}},
		{name: "future variant", edit: func(request *PreauthorizedEnrollmentMintRequest) { request.EndpointUpdateVariant = "future" }},
		{name: "zero group", edit: func(request *PreauthorizedEnrollmentMintRequest) {
			request.TargetGroupID = "00000000-0000-0000-0000-000000000000"
		}},
		{name: "unknown platform", edit: func(request *PreauthorizedEnrollmentMintRequest) { request.Platform = "ios" }},
		{name: "placement control", edit: func(request *PreauthorizedEnrollmentMintRequest) { value := "bad\x1f"; request.Placement = &value }},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := valid
			candidate.edit(&request)
			if validPreauthorizedEnrollmentMintRequest(request) {
				t.Fatalf("invalid request accepted: %#v", request)
			}
		})
	}
}

func timeForPreauthorizedEnrollmentTest() time.Time {
	return time.Date(2026, time.September, 14, 12, 0, 0, 0, time.UTC)
}
