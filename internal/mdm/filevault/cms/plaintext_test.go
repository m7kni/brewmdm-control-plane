package cms

import (
	"strings"
	"testing"
)

const parserTestKey = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX"

// The decrypted CMS content is the recovery key itself, the one shape Apple
// documents (#340).
func TestParseRecoveryKeyAcceptsTheOneDocumentedShape(t *testing.T) {
	for _, input := range []string{parserTestKey, parserTestKey + "\n", "0123-4567-89AZ-0000-ZZZZ-9999"} {
		want := strings.TrimSuffix(input, "\n")
		plain := []byte(input)
		got, ok := parseRecoveryKey(plain)
		if !ok || string(got) != want {
			t.Fatalf("shape rejected: %q", input)
		}
		// The caller clears the plaintext it decrypted; the key must not share it.
		clear(plain)
		if string(got) != want {
			t.Fatalf("parsed key aliases the decrypted plaintext: %q", input)
		}
	}
}

// Every other shape is refused, the property list the two-shape parser used to
// accept included. Each case holds a valid key, so only its shape refuses it.
func TestParseRecoveryKeyRefusesEveryOtherShape(t *testing.T) {
	const key = parserTestKey
	for _, input := range []string{
		`<?xml version="1.0"?><plist><dict><key>RecoveryKey</key><string>` + key + `</string></dict></plist>`,
		`<plist><dict><key>RecoveryKey</key><string>` + key + `</string></dict></plist>`,
		`<plist version="1.0"><dict><key>RecoveryKey</key><string>` + key + `</string></dict></plist>`,
		`<plist><string>` + key + `</string></plist>`,
		`<plist><dict/><dict><key>a</key><string>` + key + `</string></dict></plist>`,
		`<plist><dict><key>a</key><string>` + key + `</string><key>b</key><string>` + key + `</string></dict></plist>`,
		`<!DOCTYPE plist><plist><dict><key>a</key><string>` + key + `</string></dict></plist>`,
		`<plist><dict><key>a</key><string>` + key + `</string><key>a</key><string>` + key + `</string></dict></plist>`,
		`{"RecoveryKey":"` + key + `"}`,
		key + "\n\n", key + "\r\n", key + "\r", key + "\x00", key + " ",
		"\n" + key, " " + key, "\xef\xbb\xbf" + key,
		key + key, key + "\n" + key, key + "\n" + key + "\n",
		"Recovery key = '" + key + "'",
	} {
		if got, ok := parseRecoveryKey([]byte(input)); ok || got != nil {
			t.Fatalf("shape accepted: %q", input)
		}
	}
}

func TestParseRecoveryKeyRefusesMalformedKeys(t *testing.T) {
	for _, input := range []string{
		"", "\n", "abcd-EFGH-IJKL-MNOP-QRST-UVWX", "ABCD-EFGH-IJKL-MNOP-QRST",
		"ABCD-EFGH-IJKL-MNOP-QRST-UVW", "ABCD-EFGH-IJKL-MNOP-QRST-UVWXY",
		"ABCDEFGHIJKLMNOPQRSTUVWX", "ABCD_EFGH_IJKL_MNOP_QRST_UVWX",
		"ABCD-EFGH-IJKL-MNOP-QRST-UV:X", "ABCD-EFGH-IJKL-MNOP-QRST-UV@X",
		strings.Repeat("A", 4096),
	} {
		if got, ok := parseRecoveryKey([]byte(input)); ok || got != nil {
			t.Fatalf("malformed key accepted: %q", input)
		}
	}
}
