// Package obstest contains shared privacy assertions for producer qualification.
// It is not an operational logging API.
package obstest

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// AssertNoLeaks checks the exported signal representation, not just a selected
// allowlist of attributes. Fixtures must assert positive signal emission too:
// a quiet exporter is not evidence of privacy. Never print seeded bytes on
// failure; real producer fixtures may contain credentials.
func AssertNoLeaks(t testing.TB, exported []byte, seeded ...[]byte) {
	t.Helper()
	for index, raw := range seeded {
		if len(raw) == 0 {
			t.Fatalf("privacy seed %d is empty", index)
		}
		encodings := []string{string(raw), hex.EncodeToString(raw), strings.ToUpper(hex.EncodeToString(raw)),
			base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw),
			base64.URLEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw)}
		for encoding, pattern := range encodings {
			if bytes.Contains(exported, []byte(pattern)) {
				t.Errorf("export leaked seed %d encoding %d", index, encoding)
			}
		}
	}
}
