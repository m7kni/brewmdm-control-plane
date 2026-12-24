package schema_test

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func rawRefusalTarget(os, version, platform, family string) schema.Target {
	return schema.Target{OS: os, OSVersion: version, Platform: platform, ModelFamily: family, Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
}

// Every raw refusal names the payload and the key path it judged and carries its
// reason as a typed sentinel, so a caller never parses the diagnostic text.
func TestRawProfileRefusalsNameTheKeyAndTheReason(t *testing.T) {
	macOS := rawRefusalTarget("macOS", "26.4", "macos", "Mac")
	ios27 := rawRefusalTarget("iOS", "27.0", "ios", "iPhone")
	macOS27 := rawRefusalTarget("macOS", "27.0", "macos", "Mac")
	for _, test := range []struct {
		name            string
		payload         string
		paths           [][]string
		target          schema.Target
		reason          error
		key             string
		replacement     string
		wantReplacement bool
	}{
		{name: "platform unavailable key", payload: "com.apple.wifi.managed", paths: [][]string{{"CaptiveBypass"}}, target: macOS, reason: schema.ErrUnavailableOnPlatform, key: "CaptiveBypass"},
		{name: "removed key with a replacement", payload: "com.apple.applicationaccess", paths: [][]string{{"allowRapidSecurityResponseInstallation"}}, target: ios27, reason: schema.ErrRemovedAtOS, key: "allowRapidSecurityResponseInstallation", replacement: "com.apple.configuration.softwareupdate.settings", wantReplacement: true},
		{name: "removed payload with a replacement", payload: "com.apple.SoftwareUpdate", paths: nil, target: macOS27, reason: schema.ErrRemovedAtOS, key: "", replacement: "com.apple.configuration.softwareupdate.settings", wantReplacement: true},
		{name: "unknown dotted key", payload: "com.apple.MCX", paths: [][]string{{"com.apple.EnergySaver.desktop.ACPower-ProfileNumber"}}, target: macOS, reason: schema.ErrUnknownKey, key: "com.apple.EnergySaver.desktop.ACPower-ProfileNumber"},
		{name: "unknown nested key names the whole path", payload: "com.apple.wifi.managed", paths: [][]string{{"EAPClientConfiguration", "NoSuchKey"}}, target: macOS, reason: schema.ErrUnknownKey, key: "EAPClientConfiguration.NoSuchKey"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := schema.ValidateRawProfileKeys(test.payload, test.paths, test.target)
			var refused *schema.RawKeyError
			if !errors.As(err, &refused) {
				t.Fatalf("error = %v (%T), want *schema.RawKeyError", err, err)
			}
			if refused.Payload != test.payload || refused.Key != test.key || !errors.Is(err, test.reason) {
				t.Fatalf("refusal = payload %q key %q err %v, want payload %q key %q reason %v", refused.Payload, refused.Key, err, test.payload, test.key, test.reason)
			}
			for _, other := range []error{schema.ErrUnavailableOnPlatform, schema.ErrRemovedAtOS, schema.ErrUnknownKey} {
				if !errors.Is(test.reason, other) && errors.Is(err, other) {
					t.Fatalf("refusal also matches %v", other)
				}
			}
			if test.wantReplacement {
				if refused.Replacement == nil || refused.Replacement.PayloadType != test.replacement {
					t.Fatalf("replacement = %+v, want %q", refused.Replacement, test.replacement)
				}
			} else if refused.Replacement != nil {
				t.Fatalf("replacement = %+v, want none", refused.Replacement)
			}
		})
	}
}

// A removed key with no successor in the generated metadata names none: the
// field is never guessed, and a key of a payload that has a successor is not
// given that payload's.
func TestRawProfileRemovedKeyWithoutSuccessorNamesNoReplacement(t *testing.T) {
	macOS27 := rawRefusalTarget("macOS", "27.0", "macos", "Mac")
	err := schema.ValidateRawProfileKeys("com.apple.applicationaccess", [][]string{{"forceDelayedAppSoftwareUpdates"}}, macOS27)
	var refused *schema.RawKeyError
	if !errors.Is(err, schema.ErrRemovedAtOS) || !errors.As(err, &refused) || refused.Key != "forceDelayedAppSoftwareUpdates" || refused.Replacement != nil {
		t.Fatalf("error = %v (%+v), want a removed-at-os refusal naming the key and no replacement", err, refused)
	}
}

// Keys the tables allow stay accepted beside the refusals above.
func TestRawProfileRefusalKeepsUnrelatedKeysAccepted(t *testing.T) {
	macOS := rawRefusalTarget("macOS", "26.4", "macos", "Mac")
	if err := schema.ValidateRawProfileKeys("com.apple.wifi.managed", [][]string{{"SSID_STR"}, {"EncryptionType"}}, macOS); err != nil {
		t.Fatalf("valid Wi-Fi keys refused: %v", err)
	}
}
