package profiles

import (
	"strings"
	"testing"
)

// An operator profile that could set the agent's trust would let anyone who may
// edit profiles choose the policy key a Mac accepts.
func TestOperatorProfilesCannotSetTheAgentTrust(t *testing.T) {
	validator, err := NewValidator(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(name, raw string) {
		t.Helper()
		if _, err := validator.ValidateForLayer([]byte(raw)); err == nil {
			t.Errorf("layer route accepted %s", name)
		}
		if _, err := validator.Validate([]byte(raw), fixtureTarget()); err == nil {
			t.Errorf("direct route accepted %s", name)
		}
	}
	with := func(payloadType, settings string) string {
		raw := strings.Replace(validProfileXML(), "com.apple.TCC.configuration-profile-policy", payloadType, 1)
		return raw[:strings.Index(raw, "<key>Services</key>")] + settings + "</dict></array></dict></plist>"
	}
	wrapped := func(domain string) string {
		return with("com.apple.ManagedClient.preferences", "<key>PayloadContent</key><dict><key>"+domain+"</key><dict><key>Forced</key><array><dict><key>mcx_preference_settings</key><dict><key>PolicyTrust</key><dict/></dict></dict></array></dict></dict>")
	}
	for _, identifier := range []string{"app.brewmdm.agent-trust", "App.BrewMDM.Agent-Trust"} {
		refused("the profile identifier "+identifier, strings.Replace(validProfileXML(), "com.example.profile", identifier, 1))
	}
	for _, domain := range []string{"app.brewmdm.agent-trust", "uk.brewmdm.agent-trust", "App.BrewMDM.Agent-Trust", "UK.brewmdm.AGENT-trust"} {
		refused(domain, with(domain, "<key>PolicyTrust</key><dict/>"))
		refused("wrapped "+domain, wrapped(domain))
	}
	if _, err := validator.ValidateForLayer([]byte(wrapped("com.example.app"))); err != nil {
		t.Errorf("another domain is refused too: %v", err)
	}
}
