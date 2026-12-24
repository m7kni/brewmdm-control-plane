package emailaddress

import (
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

func TestCanonicalPreservesLocalPartAndLowercasesDomain(t *testing.T) {
	t.Parallel()

	got, err := Canonical("Sam.Example+alerts@EXAMPLE.Test")
	if err != nil {
		t.Fatalf("Canonical() error = %v", err)
	}
	if got != "Sam.Example+alerts@example.test" {
		t.Fatalf("Canonical() = %q", got)
	}
}

func TestCanonicalRejectsRepairAndAmbiguousSyntax(t *testing.T) {
	t.Parallel()

	for _, candidate := range []string{
		"",
		" admin@example.test",
		"admin@example.test ",
		"ad min@example.test",
		".admin@example.test",
		"admin.@example.test",
		"admin..ops@example.test",
		"\"admin\"@example.test",
		"admin@[192.0.2.1]",
		"admin@-example.test",
		"admin@example-.test",
		"admin@example..test",
		"admín@example.test",
	} {
		t.Run(candidate, func(t *testing.T) {
			t.Parallel()
			if got, err := Canonical(candidate); err == nil {
				t.Fatalf("Canonical(%q) = %q, want rejection", candidate, got)
			}
		})
	}
}

func TestCanonicalUsesOnlyInjectedBounds(t *testing.T) {
	t.Parallel()

	bounds := limits{address: 64, local: uint64(len("admin")), domain: 32, label: 16}
	if _, err := canonical("admin@example.test", bounds); err != nil {
		t.Fatalf("canonical(at bound) error = %v", err)
	}
	if _, err := canonical("admins@example.test", bounds); err == nil {
		t.Fatal("canonical(over bound) succeeded")
	}
}

func TestCanonicalAcceptsAtAndRejectsOverTheProtocolBounds(t *testing.T) {
	t.Parallel()

	const (
		localBytes = int(wave4auth.EmailMagicLinkV1CanonicalEmailLocalPartUTF8Bytes)
		labelBytes = int(wave4auth.EmailMagicLinkV1CanonicalEmailDomainLabelUTF8Bytes)
		totalBytes = int(wave4auth.EmailMagicLinkV1CanonicalEmailAddressUTF8Bytes)
	)
	localAt := strings.Repeat("a", localBytes)
	labelAt := strings.Repeat("a", labelBytes)
	for name, address := range map[string]struct{ at, over string }{
		"local part": {localAt + "@example.test", localAt + "a@example.test"},
		"label":      {"a@" + labelAt + ".test", "a@" + labelAt + "a.test"},
		"address": {
			"a@" + testDomainOfLength(t, totalBytes-len("a@"), labelBytes),
			"a@" + testDomainOfLength(t, totalBytes-len("a@")+1, labelBytes),
		},
	} {
		if _, err := Canonical(address.at); err != nil {
			t.Errorf("Canonical(%s at bound) error = %v", name, err)
		}
		if _, err := Canonical(address.over); err == nil {
			t.Errorf("Canonical(%s over bound) succeeded", name)
		}
	}
}

func testDomainOfLength(t *testing.T, length, labelLimit int) string {
	t.Helper()
	var labels []string
	remaining := length
	for remaining > 0 {
		labelBytes := min(remaining, labelLimit)
		if remaining > labelBytes && remaining-labelBytes == 1 {
			labelBytes--
		}
		labels = append(labels, strings.Repeat("a", labelBytes))
		remaining -= labelBytes
		if remaining > 0 {
			remaining--
		}
	}
	domain := strings.Join(labels, ".")
	if len(domain) != length {
		t.Fatalf("test domain length = %d, want %d", len(domain), length)
	}
	return domain
}
