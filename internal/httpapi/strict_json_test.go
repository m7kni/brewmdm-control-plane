package httpapi

import (
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestGeneratedBrowserAuthLimitsMapTheSessionCredentialBounds(t *testing.T) {
	t.Parallel()
	want := browserAuthLimits{
		GeneralSessionTokenBytes:     browserauth.BrowserAuthGeneralSessionTokenBytes,
		GeneralSessionCSRFTokenBytes: browserauth.BrowserAuthGeneralSessionCsrfTokenBytes,
	}
	if got := generatedBrowserAuthLimits(); got != want || got.GeneralSessionTokenBytes == 0 || got.GeneralSessionCSRFTokenBytes == 0 {
		t.Fatalf("generatedBrowserAuthLimits() = %#v, want %#v", got, want)
	}
}

func TestValidHTTPSOriginRefusesAnExplicitDefaultPort(t *testing.T) {
	t.Parallel()
	for origin, want := range map[string]bool{
		"https://brewmdm.test":      true,
		"https://brewmdm.test:8443": true,
		"https://brewmdm.test:443":  false,
		"https://brewmdm.test/":     false,
		"http://brewmdm.test":       false,
		"":                          false,
	} {
		if got := validHTTPSOrigin(origin); got != want {
			t.Errorf("validHTTPSOrigin(%q) = %t, want %t", origin, got, want)
		}
	}
}

// Every browser and Owner mutation decodes its body here, so these refusals
// hold before any authority or service sees the request.
func TestDecodeStrictObjectRefusesAmbiguousJSON(t *testing.T) {
	t.Parallel()
	schema := strictObject{
		fields: map[string]strictRule{
			"id": {kind: strictString},
			"response": {kind: strictObjectKind, object: strictObject{
				fields: map[string]strictRule{"attachment": {kind: strictString}},
			}},
		},
		required: required("id"),
	}
	for _, test := range []struct {
		name, body string
		accepted   bool
	}{
		{name: "exact object", body: `{"id":"a","response":{"attachment":"b"}}`, accepted: true},
		{name: "paired surrogates in a nested string", body: `{"id":"a","response":{"attachment":"\ud83d\ude00"}}`, accepted: true},
		{name: "duplicate outer key", body: `{"id":"a","id":"a"}`},
		{name: "duplicate nested key", body: `{"id":"a","response":{"attachment":"b","attachment":"b"}}`},
		{name: "unknown outer key", body: `{"id":"a","other":"b"}`},
		{name: "unknown nested key", body: `{"id":"a","response":{"other":"b"}}`},
		{name: "missing required key", body: `{"response":{}}`},
		{name: "trailing data", body: `{"id":"a"}{}`},
		{name: "invalid UTF-8 in a nested string", body: `{"id":"a","response":{"attachment":"` + string([]byte{0xff}) + `"}}`},
		{name: "unpaired high surrogate", body: `{"id":"a","response":{"attachment":"\ud800"}}`},
		{name: "unpaired low surrogate", body: `{"id":"a","response":{"attachment":"\udc00"}}`},
		{name: "high surrogate followed by a non-low surrogate", body: `{"id":"a","response":{"attachment":"\ud800\u0061"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := decodeStrictObject([]byte(test.body), schema); (err == nil) != test.accepted {
				t.Fatalf("decodeStrictObject() error = %v, want accepted=%t", err, test.accepted)
			}
		})
	}
}
