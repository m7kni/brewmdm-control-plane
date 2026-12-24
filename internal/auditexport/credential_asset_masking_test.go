package auditexport

import (
	"encoding/json"
	"strings"
	"testing"
)

// The data of a SCEP or PKCS#12 identity credential asset names its secrets
// com.apple.credential.scep Challenge and com.apple.credential.identity
// Password and Identity. They are masked by key name, wherever an audit record
// nests the document, and the non-secret members stay visible.
func TestCredentialAssetMembersAreMaskedByKeyName(t *testing.T) {
	const markerA, markerB, blob = "SYNTHETIC-SCEP-MARKER", "SYNTHETIC-P12-MARKER", "U1lOVEhFVElDLVAxMg=="
	raw := json.RawMessage(`{"scep":{"URL":"https://scep.example.test","Name":"ca","Keysize":2048,"Key Type":"RSA","Challenge":"` + markerA + `"},"changes":[{"identity":{"Identity":"` + blob + `","Password":"` + markerB + `"}}]}`)
	out := string(redact(raw))
	for _, leaked := range []string{markerA, markerB, blob} {
		if strings.Contains(out, leaked) {
			t.Fatalf("audit export disclosed %q: %s", leaked, out)
		}
	}
	for _, visible := range []string{`"URL":"https://scep.example.test"`, `"Name":"ca"`, `"Keysize":2048`, `"Key Type":"RSA"`} {
		if !strings.Contains(out, visible) {
			t.Errorf("non-secret member %s was masked: %s", visible, out)
		}
	}
	for _, key := range []string{"Challenge", "Password", "Identity"} {
		if !SensitiveMember(key, KindUnknown) {
			t.Errorf("%s must be masked by key name", key)
		}
	}
}
