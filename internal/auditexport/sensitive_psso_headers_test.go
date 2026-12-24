package auditexport

import (
	"encoding/json"
	"strings"
	"testing"
)

// #1106. Every value under PlatformSSO.AdditionalHTTPHeaders can carry a
// credential for the identity provider, so the whole dictionary is masked by
// its key name, whatever the header is called and whatever kind its value has.
func TestRedactMasksPlatformSSOAdditionalHTTPHeaders(t *testing.T) {
	for _, key := range []string{"AdditionalHTTPHeaders", "additionalHTTPHeaders", "additional_http_headers", "Additional-HTTP-Headers"} {
		if !SensitiveKey(key) || !SensitiveMember(key, KindObject) {
			t.Errorf("%s must be masked by name", key)
		}
	}
	for _, document := range []string{
		`{"PlatformSSO":{"AdditionalHTTPHeaders":{"X-Plain":"SYNTHETIC-HEADER-VALUE"},"AuthenticationMethod":"Password"}}`,
		`{"PayloadType":"com.apple.extensiblesso","PlatformSSO":{"AdditionalHTTPHeaders":{"X-Nested":{"inner":"SYNTHETIC-HEADER-VALUE"}}}}`,
		`{"PayloadContent":[{"PayloadType":"com.apple.extensiblesso","PlatformSSO":{"AdditionalHTTPHeaders":["SYNTHETIC-HEADER-VALUE"]}}]}`,
		`{"PlatformSSO":{"AdditionalHTTPHeaders":"SYNTHETIC-HEADER-VALUE"}}`,
	} {
		out := string(redact(json.RawMessage(document)))
		if strings.Contains(out, "SYNTHETIC-HEADER-VALUE") {
			t.Errorf("audit export leaked a header value: %s", out)
		}
		if !strings.Contains(out, `"AdditionalHTTPHeaders":"[redacted]"`) {
			t.Errorf("the whole dictionary must be redacted: %s", out)
		}
	}
}
