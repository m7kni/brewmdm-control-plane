package profiles

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func singlePayloadProfile(t *testing.T, payloadType string, keys map[string]any) []byte {
	t.Helper()
	payload := map[string]any{"PayloadType": payloadType, "PayloadVersion": 1, "PayloadIdentifier": "com.example.refused", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
	for key, value := range keys {
		payload[key] = value
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.profile", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadContent": []any{payload},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A key the target's platform does not offer, its OS version removed or Apple's
// schema does not define is refused with the key, its payload and a closed
// reason, instead of the bare invalid-profile refusal.
func TestValidatorNamesPlatformRemovalAndUnknownKeyRefusals(t *testing.T) {
	validator := fixtureValidator(t)
	mac := schema.Target{OS: "macOS", OSVersion: "26.4", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	ios27 := schema.Target{OS: "iOS", OSVersion: "27.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	for _, test := range []struct {
		name        string
		payload     string
		keys        map[string]any
		target      schema.Target
		cause       string
		key         string
		replacement string
		reason      error
	}{
		{"platform unavailable", "com.apple.wifi.managed", map[string]any{"CaptiveBypass": true}, mac, KeyRefusalUnavailableOnPlatform, "CaptiveBypass", "", schema.ErrUnavailableOnPlatform},
		{"removed at OS with replacement", "com.apple.applicationaccess", map[string]any{"allowRapidSecurityResponseRemoval": true}, ios27, KeyRefusalRemovedAtOS, "allowRapidSecurityResponseRemoval", "com.apple.configuration.softwareupdate.settings", schema.ErrRemovedAtOS},
		{"unknown imported key", "com.apple.MCX", map[string]any{"com.apple.EnergySaver.desktop.ACPower-ProfileNumber": 1}, mac, KeyRefusalUnknownKey, "com.apple.EnergySaver.desktop.ACPower-ProfileNumber", "", schema.ErrUnknownKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := validator.Validate(singlePayloadProfile(t, test.payload, test.keys), test.target)
			var refused *ErrRefusedKey
			if !errors.Is(err, ErrInvalidProfile) || !errors.Is(err, test.reason) || !errors.As(err, &refused) {
				t.Fatalf("error = %v (%T), want an ErrRefusedKey carrying ErrInvalidProfile and %v", err, err, test.reason)
			}
			if refused.Payload != test.payload || refused.Key != test.key || refused.Cause != test.cause || refused.Replacement != test.replacement {
				t.Fatalf("refusal = %+v, want payload %s key %s cause %s replacement %q", refused, test.payload, test.key, test.cause, test.replacement)
			}
			if !strings.Contains(err.Error(), test.key) || !strings.Contains(err.Error(), test.payload) {
				t.Fatalf("message does not name the key and payload: %v", err)
			}
		})
	}
}

// A supervision refusal keeps its own type and cause ahead of the new reasons.
func TestValidatorKeepsSupervisionRefusalDistinctFromKeyRefusals(t *testing.T) {
	validator := fixtureValidator(t)
	profileEnrolled := schema.Target{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	_, err := validator.Validate(iosRestrictionsProfile(t, map[string]any{"allowAppInstallation": false}), profileEnrolled)
	var supervised *ErrSupervisedKey
	var refused *ErrRefusedKey
	if !errors.As(err, &supervised) || errors.As(err, &refused) {
		t.Fatalf("error = %v, want ErrSupervisedKey only", err)
	}
}

// Two refused keys always name the first sorted one, on every save.
func TestValidatorNamesTheSameUnavailableKeyOnEverySave(t *testing.T) {
	validator := fixtureValidator(t)
	mac := schema.Target{OS: "macOS", OSVersion: "26.4", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	raw := singlePayloadProfile(t, "com.apple.wifi.managed", map[string]any{"CaptiveBypass": true, "ZZNoSuchKey": 1, "AAANoSuchKey": 1})
	for attempt := 0; attempt < 64; attempt++ {
		_, err := validator.Validate(raw, mac)
		var refused *ErrRefusedKey
		if !errors.As(err, &refused) || refused.Key != "AAANoSuchKey" || refused.Cause != KeyRefusalUnknownKey {
			t.Fatalf("attempt %d = %v, want unknown key AAANoSuchKey", attempt, err)
		}
	}
}
