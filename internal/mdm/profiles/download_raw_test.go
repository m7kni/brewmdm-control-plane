package profiles

import (
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

func uploadedProfile(t *testing.T, payload map[string]any) []byte {
	t.Helper()
	payload["PayloadVersion"] = 1
	payload["PayloadIdentifier"] = "com.example.upload.payload"
	payload["PayloadUUID"] = uuid.NewString()
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.upload",
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Upload", "PayloadContent": []map[string]any{payload},
	})
	if err != nil {
		t.Fatal("could not encode fixture")
	}
	return raw
}

func TestDownloadableRawProfileFollowsTheAuditMaskingRules(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload map[string]any
		want    bool
	}{
		{"plain settings", map[string]any{"PayloadType": "com.apple.dock", "autohide": true, "tilesize": 48}, true},
		{"privacy decision under Authorization", map[string]any{"PayloadType": "com.apple.TCC.configuration-profile-policy", "Services": map[string]any{"SystemPolicyAllFiles": []map[string]any{{"Identifier": "com.example.app", "IdentifierType": "bundleID", "CodeRequirement": "identifier x", "Authorization": "Allow"}}}}, true},
		{"Authorization outside a privacy payload", map[string]any{"PayloadType": "com.apple.wifi.managed", "Authorization": "x"}, false},
		{"password key", map[string]any{"PayloadType": "com.apple.wifi.managed", "Password": "x"}, false},
		{"nested shared secret", map[string]any{"PayloadType": "com.apple.vpn.managed", "IPSec": map[string]any{"SharedSecret": "x"}}, false},
		{"post-quantum pre-shared key", map[string]any{"PayloadType": "com.apple.vpn.managed", "IKEv2": map[string]any{"PPK": "x"}}, false},
		{"exchange identity by payload path", map[string]any{"PayloadType": "com.apple.eas.account", "Certificate": []byte("p12")}, false},
		{"acme issuance code", map[string]any{"PayloadType": "com.apple.security.acme", "ClientIdentifier": "x"}, false},
		{"scep challenge", map[string]any{"PayloadType": "com.apple.security.scep", "Challenge": "x"}, false},
		{"pkcs12 identity", map[string]any{"PayloadType": "com.apple.security.pkcs12", "PayloadContent": []byte("p12")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := downloadableRawProfile(uploadedProfile(t, tc.payload), "com.example.upload"); got != tc.want {
				t.Errorf("downloadable = %v, want %v", got, tc.want)
			}
		})
	}
}
