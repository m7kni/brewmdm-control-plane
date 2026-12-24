package fleetconfig

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

const (
	fixtureWiFiSecret     = "fixture-wifi-passphrase-not-exported"      // #nosec G101 -- synthetic leak sentinel, not a credential.
	fixtureIdentitySecret = "fixture-identity-password-not-exported"    // #nosec G101 -- synthetic leak sentinel, not a credential.
	fixtureKeyMaterial    = "fixture-private-key-material-not-exported" // #nosec G101 -- synthetic leak sentinel, not a credential.
)

func fixtureSecretProfile(t *testing.T) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.office-network",
		"PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "PayloadDisplayName": "Office network",
		"PayloadContent": []any{
			map[string]any{
				"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": "com.example.office-network.wifi",
				"PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "SSID_STR": "Fixture Office", "EncryptionType": "WPA2",
				"Password": fixtureWiFiSecret, "AutoJoin": true,
			},
			map[string]any{
				"PayloadType": "com.apple.security.pkcs12", "PayloadVersion": 1, "PayloadIdentifier": "com.example.office-network.identity",
				"PayloadUUID": "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "PayloadCertificateFileName": "fixture.p12",
				"Password": fixtureIdentitySecret, "PayloadContent": []byte(fixtureKeyMaterial),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fixturePlainProfile(t *testing.T) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.login-message",
		"PayloadUUID": "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "PayloadDisplayName": "Login message",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.login-message.settings",
			"PayloadUUID": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "LoginwindowText": "Fixture login message",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertNoFixtureSecret(t *testing.T, raw []byte) {
	t.Helper()
	for _, secret := range []string{fixtureWiFiSecret, fixtureIdentitySecret, fixtureKeyMaterial, base64.StdEncoding.EncodeToString([]byte(fixtureKeyMaterial))} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("exported profile kept a secret value")
		}
	}
}

func uploadedProfileResource(t *testing.T, spec uploadedProfileSpec) []byte {
	t.Helper()
	live, err := canonicalLive("MDMProfile", importedKey("MDMProfile", "11111111-1111-4111-8111-111111111111"), 1, spec.Name, spec, Limits{MaximumTargets: 1})
	if err != nil {
		t.Fatalf("canonical uploaded profile: %v", err)
	}
	return live.Canonical
}

func TestMaskProfileMasksByKeyNameAndPayloadPath(t *testing.T) {
	masked, paths, err := maskProfile(fixtureSecretProfile(t))
	if err != nil {
		t.Fatal(err)
	}
	assertNoFixtureSecret(t, masked)
	want := []string{"/PayloadContent/0/Password", "/PayloadContent/1/Password", "/PayloadContent/1/PayloadContent"}
	if !slices.Equal(paths, want) {
		t.Fatalf("masked paths = %q, want %q", paths, want)
	}
	var document map[string]any
	if err := plist.Unmarshal(masked, &document); err != nil {
		t.Fatal(err)
	}
	payloads := document["PayloadContent"].([]any)
	wifi, identity := payloads[0].(map[string]any), payloads[1].(map[string]any)
	if wifi["SSID_STR"] != "Fixture Office" || wifi["AutoJoin"] != true || wifi["Password"] != MaskedProfileValue || identity["PayloadContent"] != MaskedProfileValue || identity["PayloadCertificateFileName"] != "fixture.p12" {
		t.Fatal("masking changed a value the list does not name, or left a named one")
	}

	plain := fixturePlainProfile(t)
	unchanged, none, err := maskProfile(plain)
	if err != nil || len(none) != 0 || !bytes.Equal(unchanged, plain) {
		t.Fatal("a profile with nothing to mask was not exported byte for byte")
	}
}

// largestAcceptedUpload is the console's raw profile upload limit
// (uploadLimit in cmd/brewmdmd/mdm_console.go).
const largestAcceptedUpload = 1 << 20

// TestUploadedProfileBackupHoldsTheLargestAcceptedUpload pins that the resource
// bound leaves room for the largest profile an upload accepts once it is base64
// encoded inside its resource. Otherwise one supported profile would fail the
// whole export, unrelated resources included.
func TestUploadedProfileBackupHoldsTheLargestAcceptedUpload(t *testing.T) {
	document := map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.large-message",
		"PayloadUUID": "ffffffff-ffff-4fff-8fff-ffffffffffff", "PayloadDisplayName": "Large message",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.large-message.settings",
			"PayloadUUID": "abababab-abab-4bab-8bab-abababababab", "LoginwindowText": "",
		}},
	}
	empty, err := plist.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	document["PayloadContent"].([]any)[0].(map[string]any)["LoginwindowText"] = strings.Repeat("a", largestAcceptedUpload-len(empty))
	raw, err := plist.Marshal(document)
	if err != nil || len(raw) != largestAcceptedUpload {
		t.Fatalf("fixture is %d bytes, want %d: %v", len(raw), largestAcceptedUpload, err)
	}
	content, masked, err := maskProfile(raw)
	if err != nil || len(masked) != 0 || !bytes.Equal(content, raw) {
		t.Fatal("the largest upload was not exported byte for byte")
	}
	spec := uploadedProfileSpec{Name: "Large message", Mobileconfig: base64.StdEncoding.EncodeToString(content), EnrolmentIDs: []string{"33333333-3333-4333-8333-333333333333"}}
	live, err := canonicalLive("MDMProfile", importedKey("MDMProfile", "11111111-1111-4111-8111-111111111111"), 1, spec.Name, spec, Limits{MaximumTargets: 1})
	if err != nil {
		t.Fatalf("the largest accepted upload cannot be exported: %v", err)
	}
	restored, err := DecodeUploadedProfileBackup(live.Canonical)
	if err != nil || !bytes.Equal(restored, raw) {
		t.Fatalf("the largest accepted upload did not restore its exact bytes: %v", err)
	}
}

func TestUploadedProfileBackupRestoresOnlyUnmaskedBytes(t *testing.T) {
	plain := fixturePlainProfile(t)
	resource := uploadedProfileResource(t, uploadedProfileSpec{Name: "Login message", Mobileconfig: base64.StdEncoding.EncodeToString(plain), EnrolmentIDs: []string{"33333333-3333-4333-8333-333333333333"}})
	restored, err := DecodeUploadedProfileBackup(resource)
	if err != nil || !bytes.Equal(restored, plain) {
		t.Fatalf("unmasked backup did not restore its exact bytes: %v", err)
	}

	masked, paths, err := maskProfile(fixtureSecretProfile(t))
	if err != nil {
		t.Fatal(err)
	}
	secret := uploadedProfileResource(t, uploadedProfileSpec{Name: "Office network", Mobileconfig: base64.StdEncoding.EncodeToString(masked), MaskedPaths: paths})
	assertNoFixtureSecret(t, secret)
	if _, err := DecodeUploadedProfileBackup(secret); !errors.Is(err, ErrMaskedProfileBackup) {
		t.Fatalf("masked backup restore = %v, want ErrMaskedProfileBackup", err)
	}

	// Dropping the path list does not make the marker a value to upload.
	var stripped Resource
	if err := json.Unmarshal(secret, &stripped); err != nil {
		t.Fatal(err)
	}
	stripped.Spec = json.RawMessage(`{"name":"Office network","mobileconfig":"` + base64.StdEncoding.EncodeToString(masked) + `"}`)
	raw, err := json.Marshal(stripped)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeUploadedProfileBackup(raw); err == nil || errors.Is(err, ErrMaskedProfileBackup) {
		t.Fatal("a masked profile without its path list was accepted")
	}

	// Only the MDMProfile kind may carry profile content.
	other := bytes.Replace(resource, []byte(`"kind":"MDMProfile"`), []byte(`"kind":"MDMLayerPriority"`), 1)
	if _, err := resourceFromBytes(other); err == nil {
		t.Fatal("another kind accepted the profile content member")
	}
}
