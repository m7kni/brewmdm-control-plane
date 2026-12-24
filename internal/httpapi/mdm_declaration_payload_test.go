package httpapi

import (
	"bytes"
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMDMDeclarationPayloadAndHeadersAreClosed(t *testing.T) {
	t.Parallel()
	deep := `{"a":` + strings.Repeat(`[`, 32) + `0` + strings.Repeat(`]`, 32) + `}`
	tests := []struct {
		name  string
		value []byte
		valid bool
	}{
		{name: "valid object", value: []byte(`{"StandardConfigurations":[]}`), valid: true},
		{name: "duplicate nested key", value: []byte(`{"a":{"b":1,"b":2}}`)},
		{name: "unpaired Unicode surrogate", value: []byte(`{"a":"\ud800"}`)},
		{name: "maximum container depth", value: []byte(`{"a":` + strings.Repeat(`[`, 31) + `0` + strings.Repeat(`]`, 31) + `}`), valid: true},
		{name: "depth limit", value: []byte(deep)},
		{name: "root array", value: []byte(`[]`)},
		{name: "trailing value", value: []byte(`{"a":1} {"b":2}`)},
		{name: "invalid UTF-8", value: []byte{'{', '"', 'a', '"', ':', '"', 0xff, '"', '}'}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString(test.value)
			got, ok := decodeMDMDeclarationPayload(encoded)
			if ok != test.valid {
				t.Fatalf("decode valid=%t, want %t (bytes=%q)", ok, test.valid, got)
			}
			if test.valid && string(got) != string(test.value) {
				t.Fatalf("decoded payload=%q, want exact bytes %q", got, test.value)
			}
		})
	}

	routes := mdmDeclarationRoutes{config: MDMDeclarationRoutesConfig{ExpectedOrigin: "https://control.example.test"}}
	for _, test := range []struct {
		name  string
		key   string
		valid bool
	}{
		{name: "valid", key: strings.Repeat("k", 16), valid: true},
		{name: "missing", valid: false},
		{name: "nonvisible", key: "key with space" + strings.Repeat("x", 4), valid: false},
		{name: "too short", key: "short", valid: false},
		{name: "too long", key: strings.Repeat("k", 257), valid: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("POST", "https://control.example.test/api/v1/mdm/declarations", nil)
			if test.key != "" {
				request.Header.Set("Idempotency-Key", test.key)
			}
			_, ok := routes.idempotencyKey(request)
			if ok != test.valid {
				t.Fatalf("key valid=%t, want %t", ok, test.valid)
			}
		})
	}
	if canonicalNonzeroMDMDeclarationUUID("00000000-0000-0000-0000-000000000000") {
		t.Fatal("nil UUID accepted")
	}
	duplicate := declarationRouteRequest("/api/v1/mdm/declarations", `{}`)
	duplicate.Header.Add("Idempotency-Key", "second-visible-key")
	if _, ok := routes.idempotencyKey(duplicate); ok {
		t.Fatal("duplicate idempotency headers accepted")
	}
}

func TestMDMDeclarationAssetIsStrictAndBounded(t *testing.T) {
	t.Parallel()
	encoded := base64.StdEncoding.EncodeToString([]byte("asset"))
	valid := []byte(`{"contentType":"text/plain; charset=utf-8","contentBase64":"` + encoded + `"}`)
	contentType, content, ok := decodeMDMDeclarationAsset(valid)
	if !ok || contentType != "text/plain; charset=utf-8" || string(content) != "asset" {
		t.Fatalf("decodeMDMDeclarationAsset() = %q %q %t", contentType, content, ok)
	}
	for _, value := range []string{
		`{"contentType":"text/plain","contentBase64":"not-base64"}`,
		`{"contentType":"textplain","contentBase64":"` + encoded + `"}`,
		`{"contentType":"text/plain\r\n","contentBase64":"` + encoded + `"}`,
		`{"contentType":"text/plain","contentBase64":""}`,
	} {
		if _, _, ok := decodeMDMDeclarationAsset([]byte(value)); ok {
			t.Fatalf("decodeMDMDeclarationAsset(%s) accepted invalid asset", value)
		}
	}
	bounded, _ := declarationAssetLimits(t)
	maximum := bytes.Repeat([]byte{'a'}, bounded)
	if _, content, ok := decodeMDMDeclarationAsset([]byte(`{"contentType":"application/octet-stream","contentBase64":"` + base64.StdEncoding.EncodeToString(maximum) + `"}`)); !ok || len(content) != bounded {
		t.Fatal("decodeMDMDeclarationAsset refused a file exactly at the declarationAssetBytes limit")
	}
	over := append(maximum, 'b')
	if _, _, ok := decodeMDMDeclarationAsset([]byte(`{"contentType":"application/octet-stream","contentBase64":"` + base64.StdEncoding.EncodeToString(over) + `"}`)); ok {
		t.Fatal("decodeMDMDeclarationAsset accepted more than the declarationAssetBytes limit")
	}
}
