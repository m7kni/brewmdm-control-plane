package enrol

import "testing"

func TestADEReturnBootstrapCapabilityIsScoped(t *testing.T) {
	for version, want := range map[string]bool{"": false, "18.6": false, "26.0": true, "27.0": true} {
		if supportsADEReturnEscrow(version) != want {
			t.Errorf("unexpected return escrow support for iOS/iPadOS %q", version)
		}
	}
	for _, variant := range modeMatrix {
		variant.returnEscrow = true
		if variant.Mode != ModeADE || variant.Platform != PlatformIOS {
			if variant.valid() {
				t.Errorf("return escrow admitted on %s", variant)
			}
			continue
		}
		payload := generatedMDMPayload(t, variant)
		capabilities, ok := payload["ServerCapabilities"].([]any)
		if !ok || !contains(capabilities, capabilityBootstrapToken) || !contains(capabilities, capabilityPerUserConnections) || !contains(capabilities, capabilityToken) {
			t.Fatal("returning profile lacks a required server capability")
		}
		if _, exists := payload["PromptUserToAllowBootstrapTokenForAuthentication"]; exists {
			t.Fatal("returning iOS profile carries a Mac-only prompt")
		}
	}
}
