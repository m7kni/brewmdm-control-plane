package activationlock

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Known answers. The first row is the published raw/code/hash triple from an
// open-source MDM's organisation-linked Activation Lock guide, which locks and
// unlocks real devices; its hash was recomputed here from the raw bytes with an
// independent PBKDF2 (Python hashlib) before being written down. The all-zero
// and all-one rows pin the alphabet ends and the final three-bit symbol; their
// codes come from a direct port of Apple's sample and their hashes from the same
// independent PBKDF2. Apple's sample prints the hash with %02X, so uppercase.
func TestServerBypassCodeMatchesAppleSample(t *testing.T) {
	for _, tc := range []struct{ raw, code, key string }{
		{"b7608a5fd1fa8500c6095ee152ea4caf", "PXH8M-QYJZA-2H1J-H9CV-HN5U-KDN7", "6789C28A5A596746AF3E7E4D18FACB19C1161E4053CCCA02A3E65CE838938C0E"},
		{"00000000000000000000000000000000", "00000-00000-0000-0000-0000-0000", "DEAB860D28DEB5B7121D6D8FCF0F78E1471756D1B2C566C03277C23EA8930B4F"},
		{"ffffffffffffffffffffffffffffffff", "ZZZZZ-ZZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZ7", "ED6CFC1588B175D652D1DD6705BA7FEC058B5C76FACDD8FF41285CA0D341BD25"},
	} {
		raw, err := hex.DecodeString(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		code, err := NewServerBypassCode(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if got := string(code.Code()); got != tc.code {
			t.Fatalf("code for %s = %q, want %q", tc.raw, got, tc.code)
		}
		if got := code.EscrowKey(); got != tc.key {
			t.Fatalf("escrow key for %s = %q, want %q", tc.raw, got, tc.key)
		}
		if len(code.Code()) != ServerBypassCodeSize || !ValidCode(code.Code()) {
			t.Fatal("server code is not a code the existing custody admits")
		}
		code.Clear()
		if code.Code() != nil || code.EscrowKey() != "" {
			t.Fatal("Clear left code material behind")
		}
	}
}

func TestServerBypassCodeNeedsFullEntropyAndStaysRedacted(t *testing.T) {
	if code, err := NewServerBypassCode(bytes.NewReader(make([]byte, 15))); !errors.Is(err, ErrServerCodeUnavailable) || code != nil {
		t.Fatalf("short random read produced a code: %v", err)
	}
	if code, err := NewServerBypassCode(nil); !errors.Is(err, ErrServerCodeUnavailable) || code != nil {
		t.Fatal("missing random source produced a code")
	}
	raw, _ := hex.DecodeString("b7608a5fd1fa8500c6095ee152ea4caf")
	code, err := NewServerBypassCode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer code.Clear()
	// Both the pointer and the dereferenced value must be redacted.
	rendered := fmt.Sprintf("%v %+v %#v %s %q", code, code, code, code, code) +
		fmt.Sprintf("%v %+v %#v %s %q", *code, *code, *code, *code, *code)
	for _, secret := range []string{string(code.Code()), code.EscrowKey(), strings.ToLower(code.EscrowKey()), "PXH8M"} {
		if strings.Contains(rendered, secret) {
			t.Fatal("formatted server code exposed code material")
		}
	}
}
