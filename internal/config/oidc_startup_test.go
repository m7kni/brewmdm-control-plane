package config_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

var oidcStartupKeys = []string{
	"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE",
	"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR",
	"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE",
	"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL",
	"BREWMDM_OIDC_ATTEMPT_KEY",
	"BREWMDM_OIDC_ISSUER",
	"BREWMDM_OIDC_CLIENT_ID",
	"BREWMDM_OIDC_REDIRECT_URI",
	"BREWMDM_OIDC_BREAK_GLASS_SUBJECT",
	"BREWMDM_OIDC_BREAK_GLASS_CLAIM",
}

func oidcStartupValues() map[string]string {
	base := validConfiguration()
	values := make(map[string]string, len(oidcStartupKeys))
	for _, key := range oidcStartupKeys[:5] {
		values[key] = base[key]
	}
	values["BREWMDM_OIDC_ISSUER"] = "https://idp.example.test"
	values["BREWMDM_OIDC_CLIENT_ID"] = "synthetic-client-id"
	values["BREWMDM_OIDC_REDIRECT_URI"] = "https://console.example.test/auth/oidc/callback"
	values["BREWMDM_OIDC_BREAK_GLASS_SUBJECT"] = "synthetic-emergency-subject"
	values["BREWMDM_OIDC_BREAK_GLASS_CLAIM"] = "brewmdm_emergency"
	return values
}

func TestLoadOIDCStartupTrustAcceptsACompleteSetAndOwnsItsSecrets(t *testing.T) {
	t.Parallel()
	values := oidcStartupValues()
	trust, err := config.LoadOIDCStartupTrust(mapLookup(values))
	if err != nil {
		t.Fatalf("LoadOIDCStartupTrust() error = %v", err)
	}
	if trust.Issuer != values["BREWMDM_OIDC_ISSUER"] || trust.ClientID != values["BREWMDM_OIDC_CLIENT_ID"] || trust.RedirectURI != values["BREWMDM_OIDC_REDIRECT_URI"] ||
		trust.BreakGlassSubject != values["BREWMDM_OIDC_BREAK_GLASS_SUBJECT"] || trust.BreakGlassClaim != values["BREWMDM_OIDC_BREAK_GLASS_CLAIM"] ||
		trust.ClientSecretReference != values["BREWMDM_OIDC_CLIENT_SECRET_REFERENCE"] || trust.ClientSecretVersionLocator != values["BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR"] ||
		trust.AttemptKeyReference != values["BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE"] {
		t.Fatalf("loaded trust = %#v", trust)
	}
	wantSecret, wantKey := mustDecode(t, values["BREWMDM_OIDC_CLIENT_SECRET_MATERIAL"]), mustDecode(t, values["BREWMDM_OIDC_ATTEMPT_KEY"])
	if !bytes.Equal(trust.ClientSecretMaterial(), wantSecret) || !bytes.Equal(trust.AttemptKey(), wantKey) {
		t.Fatal("secret accessors did not return the configured material")
	}
	// Mutating a returned slice must not change what the same value or the next
	// load returns: each accessor call hands out an owned copy.
	secret, key := trust.ClientSecretMaterial(), trust.AttemptKey()
	for index := range secret {
		secret[index] ^= 0xff
	}
	for index := range key {
		key[index] ^= 0xff
	}
	if !bytes.Equal(trust.ClientSecretMaterial(), wantSecret) || !bytes.Equal(trust.AttemptKey(), wantKey) {
		t.Fatal("mutating a returned slice changed the retained secret")
	}
	next, err := config.LoadOIDCStartupTrust(mapLookup(values))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(next.ClientSecretMaterial(), wantSecret) || !bytes.Equal(next.AttemptKey(), wantKey) {
		t.Fatal("a later load returned mutated secret material")
	}
}

func TestLoadOIDCStartupTrustRequiresEveryKeyAndNamesIt(t *testing.T) {
	t.Parallel()
	if _, err := config.LoadOIDCStartupTrust(nil); err == nil {
		t.Fatal("nil lookup was accepted")
	}
	for _, key := range oidcStartupKeys {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			values := oidcStartupValues()
			delete(values, key)
			_, err := config.LoadOIDCStartupTrust(mapLookup(values))
			if err == nil {
				t.Fatalf("a set without %s was accepted", key)
			}
			got, _, ok := config.FailureDetails(err)
			if !ok || string(got) != key {
				t.Fatalf("failure names %q (typed=%t), want %q", got, ok, key)
			}
		})
	}
}

func TestLoadOIDCStartupTrustRefusesMalformedValues(t *testing.T) {
	t.Parallel()
	const (
		issuer   = "BREWMDM_OIDC_ISSUER"
		redirect = "BREWMDM_OIDC_REDIRECT_URI"
		client   = "BREWMDM_OIDC_CLIENT_ID"
		subject  = "BREWMDM_OIDC_BREAK_GLASS_SUBJECT"
		claim    = "BREWMDM_OIDC_BREAK_GLASS_CLAIM"
	)
	for _, test := range []struct{ name, key, value string }{
		{"issuer over http", issuer, "http://idp.example.test"},
		{"issuer with a query", issuer, "https://idp.example.test?tenant=synthetic"},
		{"issuer with an empty query", issuer, "https://idp.example.test?"},
		{"issuer with explicit 443", issuer, "https://idp.example.test:443"},
		{"issuer with a fragment", issuer, "https://idp.example.test#frag"},
		{"issuer with user info", issuer, "https://user@idp.example.test"},
		{"redirect with a fragment", redirect, "https://console.example.test/auth/oidc/callback#frag"},
		{"redirect over http", redirect, "http://console.example.test/auth/oidc/callback"},
		{"client id with leading space", client, " synthetic-client-id"},
		{"client id with trailing space", client, "synthetic-client-id "},
		{"client id with a control character", client, "synthetic\x07client"},
		{"client id with a tab", client, "synthetic\tclient"},
		{"subject with leading space", subject, " synthetic-emergency-subject"},
		{"subject with trailing newline", subject, "synthetic-emergency-subject\n"},
		{"subject with a control character", subject, "synthetic\x00subject"},
		{"claim email", claim, "email"},
		{"claim Groups", claim, "Groups"},
		{"claim sub", claim, "sub"},
		{"claim with a space", claim, "has space"},
		{"empty claim", claim, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			values := oidcStartupValues()
			values[test.key] = test.value
			_, err := config.LoadOIDCStartupTrust(mapLookup(values))
			if err == nil {
				t.Fatalf("%s=%q was accepted", test.key, test.value)
			}
			got, _, ok := config.FailureDetails(err)
			if !ok || string(got) != test.key {
				t.Fatalf("failure names %q (typed=%t), want %q", got, ok, test.key)
			}
		})
	}
}

func TestLoadOIDCStartupTrustRefusesUnrepresentableClaimValuesByKey(t *testing.T) {
	t.Parallel()
	const key = "BREWMDM_OIDC_BREAK_GLASS_CLAIM_VALUE"
	const marker = "fixture-claim-content"
	for _, tt := range []struct{ name, value string }{
		{"NUL", marker + "\x00"},
		{"invalid UTF-8", marker + "\xff"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			values := oidcStartupValues()
			values[key] = tt.value
			_, err := config.LoadOIDCStartupTrust(mapLookup(values))
			if err == nil {
				t.Fatal("an unrepresentable emergency claim value was accepted")
			}
			got, _, ok := config.FailureDetails(err)
			if !ok || string(got) != key || !strings.Contains(err.Error(), key) || strings.Contains(err.Error(), marker) {
				t.Fatal("refusal did not name only the configuration key")
			}
		})
	}
}

func TestLoadOIDCStartupTrustAcceptsAUniformResourceIdentifierClaimName(t *testing.T) {
	t.Parallel()
	values := oidcStartupValues()
	values["BREWMDM_OIDC_BREAK_GLASS_CLAIM"] = "https://example.test/brewmdm-emergency"
	trust, err := config.LoadOIDCStartupTrust(mapLookup(values))
	if err != nil || trust.BreakGlassClaim != "https://example.test/brewmdm-emergency" {
		t.Fatalf("URI-form claim name: trust claim=%q err=%v", trust.BreakGlassClaim, err)
	}
}
