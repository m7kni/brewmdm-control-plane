package declarative

import "testing"

// Synthetic payloads based on the changed Apple 27.3 examples. Composed
// identifiers were already specified on the release. These are authoring
// fixtures, not a code-signature match or an installed network extension.
func TestAppleRelease273ClarifiedExamplesUseExistingReleaseSchema(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, suffix, scope, body string }{
		{"macOS DNS proxy", "network.dns-proxy", "system", `{"VisibleName":"DNS Proxy","AppBundleIdentifier":"com.example.dns","ProviderComposedIdentifier":"com.example.dns.provider {identifier \"com.example.dns.provider\" and anchor apple generic}","ProviderConfiguration":{"resolver":{"ipaddress":"192.0.2.53"}}}`},
		{"VPN plug-in bundle", "network.vpn.vpn-plugin", "system", `{"VisibleName":"Corporate VPN","HostName":"vpn.example.test","SubType":"com.example.vpn","Provider":{"ComposedIdentifier":"com.example.vpn.plugin"},"Authentication":{"Method":"Password","CredentialsAssetReference":"com.example.credentials"}}`},
		{"macOS VPN plug-in requirement", "network.vpn.vpn-plugin", "system", `{"VisibleName":"Corporate VPN","HostName":"vpn.example.test","SubType":"com.example.vpn","Provider":{"ComposedIdentifier":"com.example.vpn.plugin {identifier \"com.example.vpn.plugin\" and anchor apple generic}"},"Authentication":{"Method":"Password","CredentialsAssetReference":"com.example.credentials"}}`},
		{"macOS socket filter", "webcontent-filter.plugin", "system", `{"VisibleName":"Content Filter","PluginBundleID":"com.example.filter","Filter":{"Sockets":{"Enabled":true,"ProviderComposedIdentifier":"com.example.filter.provider {anchor apple generic}"}}}`},
		{"privacy code requirement", "app.settings", "user", `{"Privacy":{"PermissionDefaults":{"com.example.finance {identifier \"com.example.finance\" and anchor apple generic and (certificate 1[field.1.2.840.113635.100.6.2.6] exists or info[CFBundleShortVersionString] >= \"2.0\")}":{"OrganizationJustification":"Scan receipts","Camera":"Allow"}}}}`},
		{"SMB service identifier", "services.configuration-files", "system", `{"ServiceType":"com.apple.smbclient","DataAssetReference":"com.example.service-files"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := decodeDeclarationPayload([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			target := macTarget("27.2", "supervised")
			target.Scope = tc.scope
			if tc.scope == "user" {
				target.Channel = "user"
			}
			if err := validateSave("configuration", "com.apple.configuration."+tc.suffix, "com.example.fixture", payload, target, false); err != nil {
				t.Fatalf("existing release authoring rejected this wire shape: %v", err)
			}
		})
	}
}
