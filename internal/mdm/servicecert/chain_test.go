package servicecert

import "testing"

// BMC-0206.07 AC1: the intended use must match the key. Wi-Fi EAP-TLS and
// certificate IKEv2 authenticate by signing the handshake, so an
// encryption-only identity (Apple SCEP Key Usage 4) is refused for them and
// admitted only for an identity no network payload uses.
func TestNetworkPayloadsNeedASigningKey(t *testing.T) {
	limits := testLimits(t)
	for name, change := range map[string]func(*Settings){
		"wifi and vpn": func(*Settings) {},
		"wifi only":    func(s *Settings) { s.VPN = nil },
		"vpn only":     func(s *Settings) { s.WiFi = nil },
	} {
		settings := testSettings()
		change(&settings)
		settings.KeyUsage = 4
		if err := Validate(settings, limits, "https://mdm.example.test"); err == nil {
			t.Errorf("%s: encryption-only key accepted", name)
		}
		for _, usage := range []int64{1, 5} {
			settings.KeyUsage = usage
			if err := Validate(settings, limits, "https://mdm.example.test"); err != nil {
				t.Errorf("%s: key usage %d refused: %v", name, usage, err)
			}
		}
	}
	identityOnly := testSettings()
	identityOnly.WiFi, identityOnly.VPN, identityOnly.KeyUsage = nil, nil, 4
	if err := Validate(identityOnly, limits, "https://mdm.example.test"); err != nil {
		t.Fatalf("encryption-only identity without networks refused: %v", err)
	}
}
