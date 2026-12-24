package schema_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

var rawWireKeyTarget = schema.Target{OS: "macOS", OSVersion: "15.0", Channel: "device", Enrollment: "device", Scope: "system"}

// Raw keys are matched by whole wire key, so dotted wire keys must resolve and
// near misses must stay refused.
func TestRawProfileKeysMatchDottedWireKeys(t *testing.T) {
	const energy = "com.apple.EnergySaver.desktop.ACPower"
	for _, test := range []struct {
		name    string
		payload string
		paths   [][]string
		valid   bool
	}{
		{"energy saver dictionary", "com.apple.MCX", [][]string{{energy}}, true},
		{"energy saver child", "com.apple.MCX", [][]string{{energy}, {energy, "Display Sleep Timer"}}, true},
		{"energy saver portable battery", "com.apple.MCX", [][]string{{"com.apple.EnergySaver.portable.BatteryPower", "System Sleep Timer"}}, true},
		{"energy saver schedule nesting", "com.apple.MCX", [][]string{{"com.apple.EnergySaver.desktop.Schedule"}, {"com.apple.EnergySaver.desktop.Schedule", "RepeatingPowerOn", "time"}}, true},
		{"mobility dotted key", "com.apple.MCX", [][]string{{"cachedaccounts.askForSecureTokenAuthBypass"}}, true},
		{"undotted key still matches", "com.apple.MCX", [][]string{{"SleepDisabled"}, {"timeServer"}}, true},
		{"unknown dotted key", "com.apple.MCX", [][]string{{"com.apple.EnergySaver.desktop.Unknown"}}, false},
		{"unknown dotted key under known prefix", "com.apple.MCX", [][]string{{energy + ".Unknown"}}, false},
		{"unknown child of dotted dictionary", "com.apple.MCX", [][]string{{energy, "Unknown"}}, false},
		{"truncated dotted key", "com.apple.MCX", [][]string{{"com.apple.EnergySaver"}}, false},
		{"dotted key with extra suffix", "com.apple.MCX", [][]string{{energy + "x"}}, false},
		{"dotted key prefix only", "com.apple.MCX", [][]string{{"com.apple.EnergySaver.desktop"}}, false},
		{"unknown key beside dotted key", "com.apple.MCX", [][]string{{energy}, {"Unexpected"}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := schema.ValidateRawProfileKeys(test.payload, test.paths, rawWireKeyTarget)
			if test.valid && err != nil {
				t.Fatalf("valid wire key rejected: %v", err)
			}
			if !test.valid && err == nil {
				t.Fatal("unknown wire key accepted")
			}
		})
	}
}

// A generated ANY segment is an ANY-keyed dictionary: any one key is accepted,
// keys the schema pins keep their own verdict, and nothing else widens.
func TestRawProfileKeysMatchAnyKeyedDictionaries(t *testing.T) {
	const sso = "com.apple.extensiblesso"
	for _, test := range []struct {
		name    string
		payload string
		paths   [][]string
		valid   bool
	}{
		{"vendor key in ExtensionData", sso, [][]string{{"ExtensionData"}, {"ExtensionData", "ExampleVendorKey"}}, true},
		{"several vendor keys", sso, [][]string{{"ExtensionData", "ExampleVendorKey"}, {"ExtensionData", "another.vendor.key"}}, true},
		{"nested vendor value (any valued)", sso, [][]string{{"ExtensionData", "ExampleVendorKey"}, {"ExtensionData", "ExampleVendorKey", "nested"}}, true},
		{"pinned kerberos key beside vendor key", sso, [][]string{{"ExtensionData", "cacheName"}, {"ExtensionData", "ExampleVendorKey"}}, true},
		{"nested value under a pinned key is judged by the pinned item", sso, [][]string{{"ExtensionData", "cacheName"}, {"ExtensionData", "cacheName", "nested"}}, false},
		{"nested value under a pinned dictionary key", sso, [][]string{{"ExtensionData", "credentialBundleIdACL", "nested"}}, false},
		{"unknown key beside ExtensionData", sso, [][]string{{"ExtensionData", "ExampleVendorKey"}, {"UnexpectedRoot"}}, false},
		{"unknown key with ExtensionData prefix", sso, [][]string{{"ExtensionDataX"}}, false},
		{"vendor key at the root is not ExtensionData", sso, [][]string{{"ExampleVendorKey"}}, false},
		{"string valued ANY rejects nesting", sso, [][]string{{"PlatformSSO", "AuthorizationGroups", "admin"}, {"PlatformSSO", "AuthorizationGroups", "admin", "nested"}}, false},
		{"dnsProxy vendor configuration", "com.apple.dnsProxy.managed", [][]string{{"ProviderConfiguration"}, {"ProviderConfiguration", "ExampleVendorKey"}, {"ProviderConfiguration", "ExampleVendorKey", "nested"}}, true},
		{"dnsProxy unknown sibling", "com.apple.dnsProxy.managed", [][]string{{"ExampleVendorKey"}}, false},
		{"web content filter vendor config", "com.apple.webcontent-filter", [][]string{{"VendorConfig"}, {"VendorConfig", "ExampleVendorKey"}, {"VendorConfig", "ExampleVendorKey", "nested"}}, true},
		{"web content filter unknown sibling", "com.apple.webcontent-filter", [][]string{{"ExampleVendorKey"}}, false},
		{"preference settings forced", "com.apple.ManagedClient.preferences", [][]string{{"PayloadContent"}, {"PayloadContent", "com.example.app"}, {"PayloadContent", "com.example.app", "Forced"}, {"PayloadContent", "com.example.app", "Forced", "mcx_preference_settings"}, {"PayloadContent", "com.example.app", "Forced", "mcx_preference_settings", "ExampleSetting"}, {"PayloadContent", "com.example.app", "Forced", "mcx_preference_settings", "ExampleSetting", "nested"}}, true},
		{"preference settings set-once", "com.apple.ManagedClient.preferences", [][]string{{"PayloadContent", ".GlobalPreferences", "Set-Once", "mcx_preference_settings", "ExampleSetting"}}, true},
		{"preference settings unknown domain child", "com.apple.ManagedClient.preferences", [][]string{{"PayloadContent", "com.example.app", "Unexpected"}}, false},
		{"preference settings unknown element child", "com.apple.ManagedClient.preferences", [][]string{{"PayloadContent", "com.example.app", "Forced", "Unexpected"}}, false},
		{"preference settings unknown root", "com.apple.ManagedClient.preferences", [][]string{{"Unexpected"}}, false},
		{"802.1x free-form payload", "com.apple.firstethernet.managed", [][]string{{"AcceptEAPTypes"}, {"EAPClientConfiguration"}, {"EAPClientConfiguration", "UserName"}}, true},
		{"802.1x global payload", "com.apple.globalethernet.managed", [][]string{{"EAPClientConfiguration", "AcceptEAPTypes"}}, true},
		{"payload without a root ANY stays closed", "com.apple.mobiledevice.passwordpolicy", [][]string{{"ExampleVendorKey"}}, false},
		{"ANY with a string value does not nest", "com.apple.mobiledevice.passwordpolicy", [][]string{{"customRegex", "passwordContentDescription", "en"}, {"customRegex", "passwordContentDescription", "en", "nested"}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := schema.ValidateRawProfileKeys(test.payload, test.paths, rawWireKeyTarget)
			if test.valid && err != nil {
				t.Fatalf("valid ANY-keyed path rejected: %v", err)
			}
			if !test.valid && err == nil {
				t.Fatal("unknown path accepted")
			}
		})
	}
}

// Exercise the real unsigned-profile validator for the ExtensionData path.
func TestExtensibleSSOVendorDataThroughProfileValidator(t *testing.T) {
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		extra map[string]any
		valid bool
	}{
		{"vendor key", map[string]any{"ExtensionData": map[string]any{"ExampleVendorKey": "value", "ExampleNested": map[string]any{"a": 1}}}, true},
		{"empty ExtensionData", map[string]any{"ExtensionData": map[string]any{}}, true},
		{"unknown key beside ExtensionData", map[string]any{"ExtensionData": map[string]any{"ExampleVendorKey": "value"}, "Unexpected": true}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := map[string]any{
				"PayloadType": "com.apple.extensiblesso", "PayloadVersion": 1,
				"PayloadIdentifier": "app.example.sso.payload", "PayloadUUID": "11111111-1111-4111-8111-111111111111",
				"ExtensionIdentifier": "app.example.sso", "TeamIdentifier": "TEAMFIXTURE", "Type": "Redirect",
				"URLs": []any{"https://sso.example.test/"},
			}
			for key, value := range test.extra {
				payload[key] = value
			}
			raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "app.example.sso", "PayloadUUID": "22222222-2222-4222-8222-222222222222", "PayloadDisplayName": "SSO fixture", "PayloadContent": []any{payload}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = validator.Validate(raw, rawWireKeyTarget)
			if test.valid && err != nil {
				t.Fatalf("valid vendor data rejected: %v", err)
			}
			if !test.valid && !errors.Is(err, profiles.ErrInvalidProfile) {
				t.Fatalf("unknown key accepted: %v", err)
			}
		})
	}
}

// The pinned Apple definition of the 802.1x payloads says User Enrollment
// payloads do not support the proxy keys (mdm/profiles/com.apple.*ethernet*.yaml,
// payloadkeys ANY content). The generated tables only carry the root ANY, so
// the refusal is applied to those root keys by name.
func TestEthernetPayloadsRefuseProxyKeysForUserEnrollment(t *testing.T) {
	proxyKeys := []string{"ProxyType", "ProxyServer", "ProxyServerPort", "ProxyUsername", "ProxyPassword", "ProxyPACURL", "ProxyPACFallbackAllowed"}
	user := schema.Target{OS: "macOS", OSVersion: "15.0", Channel: "user", Enrollment: "user", Scope: "user"}
	iosUser := schema.Target{OS: "iOS", OSVersion: "18.0", Channel: "user", Enrollment: "user", Scope: "user"}
	device := rawWireKeyTarget
	iosDevice := schema.Target{OS: "iOS", OSVersion: "18.0", Channel: "device", Enrollment: "device", Scope: "system"}
	payloads := []string{"com.apple.firstethernet.managed", "com.apple.firstactiveethernet.managed", "com.apple.secondethernet.managed", "com.apple.secondactiveethernet.managed", "com.apple.thirdethernet.managed", "com.apple.thirdactiveethernet.managed", "com.apple.globalethernet.managed"}
	for _, payload := range payloads {
		for _, key := range proxyKeys {
			userTargets, deviceTargets := []schema.Target{user}, []schema.Target{device}
			if payload == "com.apple.globalethernet.managed" {
				userTargets, deviceTargets = append(userTargets, iosUser), append(deviceTargets, iosDevice)
			}
			for _, target := range userTargets {
				err := schema.ValidateRawProfileKeys(payload, [][]string{{key}}, target)
				if !errors.Is(err, schema.ErrUserEnrollmentForbidden) {
					t.Errorf("%s %s on %s User Enrollment = %v, want ErrUserEnrollmentForbidden", payload, key, target.OS, err)
				}
				// The free-form refusal names payload and key like every other raw key refusal.
				var keyErr *schema.RawKeyError
				if !errors.As(err, &keyErr) || keyErr.Payload != payload || keyErr.Key != key {
					t.Errorf("%s %s on %s User Enrollment = %#v, want a RawKeyError naming payload and key", payload, key, target.OS, err)
				}
				if err := schema.UserEnrollmentRefusal(schema.FamilyProfile, payload, [][]string{{key}}, target); !errors.Is(err, schema.ErrUserEnrollmentForbidden) || !strings.Contains(err.Error(), key) {
					t.Errorf("%s %s UserEnrollmentRefusal on %s = %v", payload, key, target.OS, err)
				}
			}
			for _, target := range deviceTargets {
				if err := schema.ValidateRawProfileKeys(payload, [][]string{{key}}, target); err != nil {
					t.Errorf("%s %s on %s device enrolment = %v, want accepted", payload, key, target.OS, err)
				}
			}
		}
		if err := schema.ValidateRawProfileKeys(payload, [][]string{{"AcceptEAPTypes"}, {"EAPClientConfiguration"}, {"EAPClientConfiguration", "UserName"}}, user); err != nil {
			t.Errorf("%s non-proxy keys on User Enrollment = %v, want accepted", payload, err)
		}
	}
	// The same key on a payload with no such statement is untouched.
	if err := schema.ValidateRawProfileKeys("com.apple.firstethernet.managed", [][]string{{"ProxyTypeX"}}, user); err != nil {
		t.Errorf("unrelated key = %v", err)
	}
	// Only root keys: a nested key of the same name is not a proxy key.
	if err := schema.ValidateRawProfileKeys("com.apple.firstethernet.managed", [][]string{{"EAPClientConfiguration", "ProxyType"}}, user); err != nil {
		t.Errorf("nested key = %v", err)
	}
}

// Through the real unsigned-profile validator, a User Enrollment target keeps
// Apple's reason on the error chain for a forbidden 802.1x proxy key.
func TestEthernetProxyKeyThroughProfileValidatorForUserEnrollment(t *testing.T) {
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	build := func(extra map[string]any) []byte {
		payload := map[string]any{
			"PayloadType": "com.apple.firstethernet.managed", "PayloadVersion": 1,
			"PayloadIdentifier": "app.example.ethernet.payload", "PayloadUUID": "11111111-1111-4111-8111-111111111111",
			"AcceptEAPTypes": []any{int64(25)},
		}
		for key, value := range extra {
			payload[key] = value
		}
		raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "app.example.ethernet", "PayloadUUID": "22222222-2222-4222-8222-222222222222", "PayloadDisplayName": "Ethernet fixture", "PayloadContent": []any{payload}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	user := schema.Target{OS: "macOS", OSVersion: "15.0", Channel: "user", Enrollment: "user", Scope: "user"}
	proxied := build(map[string]any{"ProxyType": "Manual", "ProxyServer": "proxy.example.test"})
	if _, err := validator.Validate(proxied, user); !errors.Is(err, profiles.ErrInvalidProfile) || !errors.Is(err, schema.ErrUserEnrollmentForbidden) {
		t.Fatalf("User Enrollment proxy keys = %v, want ErrInvalidProfile with ErrUserEnrollmentForbidden", err)
	}
	if _, err := validator.Validate(proxied, rawWireKeyTarget); errors.Is(err, schema.ErrUserEnrollmentForbidden) {
		t.Fatalf("device enrolment refused for a User Enrollment reason: %v", err)
	}
}
