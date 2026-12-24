package oidc

import (
	"net/url"
	"testing"
)

// The composition that stores People profiles and verified report contacts asks
// for profile and email; one without a contact cipher still asks for openid alone.
func TestSignInAsksForTheEmailScopeOnlyWithAContactCipher(t *testing.T) {
	t.Parallel()
	plain := newEmergencyHarness(t)
	if err := plain.boot(startupTrustFor(t, plain.idp, nil)); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		harness *emergencyHarness
		want    string
	}{"no contact cipher": {plain, "openid"}, "contact cipher": {contactHarness(t), "openid profile email"}} {
		service, err := test.harness.factory.Active(test.harness.ctx)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		request, err := service.BeginAuthorization(test.harness.ctx)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		location, err := url.Parse(request.URL)
		if err != nil {
			t.Fatal(err)
		}
		if got := location.Query().Get("scope"); got != test.want {
			t.Errorf("%s asks for %q, want %q", name, got, test.want)
		}
	}
}
