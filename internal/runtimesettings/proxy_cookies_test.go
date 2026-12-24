package runtimesettings

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The proxy cookie list ships with Cloudflare Access's cookie, accepts only
// cookie names, and can never name a BrewMDM cookie, which would let a bearer
// request carry a console session (#2953).
func TestIgnoredProxyCookiesAreCookieNamesButNeverBrewMDMs(t *testing.T) {
	if got := IgnoredProxyCookies.Default(); !slices.Equal(got, []string{"CF_Authorization"}) {
		t.Fatalf("shipped default = %v, want [CF_Authorization]", got)
	}
	definition := IgnoredProxyCookies.Definition()
	many := make([]string, 17)
	for index := range many {
		many[index] = "proxy" + strings.Repeat("x", index)
	}
	for _, tc := range []struct {
		name  string
		value any
		ok    bool
	}{
		{"default", []string{"CF_Authorization"}, true},
		{"several proxies", []string{"CF_Authorization", "_oauth2_proxy", "__Host-GCP_IAP_AUTH_TOKEN_0A1B"}, true},
		{"empty list", []string{}, true},
		{"sixteen names", many[:16], true},
		{"seventeen names", many, false},
		{"128 characters", []string{strings.Repeat("a", 128)}, true},
		{"129 characters", []string{strings.Repeat("a", 129)}, false},
		{"session cookie", []string{"__Host-brewmdm-session"}, false},
		{"CSRF cookie beside a proxy cookie", []string{"CF_Authorization", "__Host-brewmdm-csrf"}, false},
		{"own name in another case", []string{"__host-BrewMDM-session"}, false},
		{"own name without a prefix", []string{"brewmdm"}, false},
		{"empty name", []string{""}, false},
		{"space", []string{"CF Authorization"}, false},
		{"separator", []string{"CF_Authorization;x"}, false},
		{"equals", []string{"CF_Authorization=x"}, false},
		{"non-ASCII", []string{"cookieé"}, false},
		{"duplicate", []string{"CF_Authorization", "CF_Authorization"}, false},
	} {
		raw, err := json.Marshal(tc.value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := definition.Canonical(raw); (err == nil) != tc.ok {
			t.Errorf("%s: Canonical(%s) error = %v, want accepted=%t", tc.name, raw, err, tc.ok)
		}
	}
	// A value saved before a release refused it is never applied.
	ctx := t.Context()
	if got, err := IgnoredProxyCookies.Get(ctx, Static{IgnoredProxyCookies.Key(): []string{"__Host-brewmdm-session"}}); err != nil || !slices.Equal(got, []string{"CF_Authorization"}) {
		t.Fatalf("stored own cookie = %v, %v; want the default", got, err)
	}
	if got, err := IgnoredProxyCookies.Get(ctx, Static{IgnoredProxyCookies.Key(): []string{}}); err != nil || len(got) != 0 {
		t.Fatalf("stored empty list = %v, %v; want none ignored", got, err)
	}
}
