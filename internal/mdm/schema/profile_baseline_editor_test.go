package schema_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func baselineProfile(t *testing.T, payloadType string, input map[string]any) []byte {
	t.Helper()
	payload := map[string]any{"PayloadType": payloadType, "PayloadVersion": 1, "PayloadIdentifier": "com.example.baseline.payload", "PayloadUUID": "11111111-1111-4111-8111-111111111111"}
	for key, value := range input {
		payload[key] = value
	}
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadScope": "System", "PayloadIdentifier": "com.example.baseline", "PayloadUUID": "22222222-2222-4222-8222-222222222222", "PayloadDisplayName": "Baseline", "PayloadContent": []any{payload}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestProfileBaselineAuthoringValidator(t *testing.T) {
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	target := schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"}
	for _, fixture := range []struct {
		name    string
		payload map[string]any
	}{
		{"com.apple.security.firewall", map[string]any{"EnableFirewall": true, "Applications": []any{map[string]any{"BundleID": "com.example.app", "Allowed": false}}}},
		{"com.apple.systempolicy.control", map[string]any{"EnableAssessment": true, "AllowIdentifiedDevelopers": false}},
		{"com.apple.servicemanagement", map[string]any{"Rules": []any{map[string]any{"RuleType": "BundleIdentifier", "RuleValue": "com.example.app", "TeamIdentifier": "TEAMFIXTURE", "Comment": "Managed app"}}}},
		{"com.apple.notificationsettings", map[string]any{"NotificationSettings": []any{map[string]any{"BundleIdentifier": "com.example.app", "NotificationsEnabled": true, "AlertType": 2}}}},
		{"com.apple.system-extension-policy", map[string]any{"AllowedTeamIdentifiers": []any{"TEAMFIXTURE"}}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			if _, err := validator.Validate(baselineProfile(t, fixture.name, fixture.payload), target); err != nil {
				t.Fatalf("valid baseline profile refused: %v", err)
			}
		})
	}
}

func TestManagedLoginItemsNormalizationIsBounded(t *testing.T) {
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	target := schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"}
	for _, fixture := range []struct {
		name    string
		payload map[string]any
	}{
		{"unknown root", map[string]any{"Unexpected": true}},
		{"Rule is not a root wildcard", map[string]any{"Rule": map[string]any{"RuleType": "BundleIdentifier"}}},
		{"ANY is not a root wildcard", map[string]any{"ANY": true}},
		{"unknown item key", map[string]any{"Rules": []any{map[string]any{"Unexpected": true}}}},
		{"literal structural marker", map[string]any{"Rules": []any{map[string]any{"Rule": map[string]any{"RuleType": "BundleIdentifier"}}}}},
		{"arbitrary item suffix", map[string]any{"Rules": []any{map[string]any{"UnexpectedItem": "unknown"}}}},
		{"arbitrary dictionary suffix", map[string]any{"Rules": []any{map[string]any{"UnexpectedDict": map[string]any{"RuleType": "BundleIdentifier"}}}}},
		{"nested ANY is not a wildcard", map[string]any{"Rules": []any{map[string]any{"ANY": "unknown"}}}},
		{"scalar field cannot have child keys", map[string]any{"Rules": []any{map[string]any{"RuleType": map[string]any{"Rule": "BundleIdentifier"}}}}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			if _, err := validator.Validate(baselineProfile(t, "com.apple.servicemanagement", fixture.payload), target); !errors.Is(err, profiles.ErrInvalidProfile) {
				t.Fatalf("malformed path accepted: %v", err)
			}
		})
	}
	valid := baselineProfile(t, "com.apple.servicemanagement", map[string]any{"Rules": []any{map[string]any{"RuleType": "BundleIdentifier", "RuleValue": "com.example.app"}}})
	for _, fixture := range []struct {
		name   string
		target schema.Target
	}{
		{"old OS", schema.Target{OS: "macOS", OSVersion: "12.0", Channel: "device", Enrollment: "device", Scope: "system"}},
		{"unsupported OS", schema.Target{OS: "iOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"}},
		{"user channel", schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "user", Enrollment: "device", Scope: "system"}},
		{"user enrollment", schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "user", Scope: "system"}},
		{"malformed target", schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "other", Enrollment: "device", Scope: "system"}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			if _, err := validator.Validate(valid, fixture.target); !errors.Is(err, profiles.ErrInvalidProfile) {
				t.Fatalf("illegal target accepted: %v", err)
			}
		})
	}
	// A reverse-DNS type outside com.apple is a bounded third-party preference
	// domain (BMC-0382) and no longer an unknown type; an unknown com.apple type
	// still is.
	for _, payloadType := range []string{"com.apple.notAGeneratedType", "com.apple.mdm", "com.apple.security.scep", "com.apple.notificationsettings"} {
		t.Run("payload type "+payloadType, func(t *testing.T) {
			if _, err := validator.Validate(baselineProfile(t, payloadType, map[string]any{"Rules": []any{map[string]any{"RuleType": "BundleIdentifier", "RuleValue": "com.example.app"}}}), target); !errors.Is(err, profiles.ErrInvalidProfile) {
				t.Fatalf("unknown/reserved/unrelated payload type accepted: %v", err)
			}
		})
	}
	if _, err := validator.Validate(bytes.Replace(valid, []byte("<array>"), []byte("<unsupported-type>"), 1), target); !errors.Is(err, profiles.ErrInvalidProfile) {
		t.Fatalf("malformed plist type accepted: %v", err)
	}
	if err := schema.ValidateRawProfileKeys("com.apple.TCC.configuration-profile-policy", [][]string{{"Services", "AddressBook", "Rule", "Identifier"}}, target); err == nil {
		t.Fatal("Rule normalization leaked to PPPC")
	}
}

func TestProfileBaselineDescriptorsMatchBrowserAndCanonicalPaths(t *testing.T) {
	data, err := os.ReadFile("../../../web/src/features/mdm-profiles/profile-baseline-editor-descriptors.generated.json")
	if err != nil {
		t.Fatal(err)
	}
	var browser map[string]json.RawMessage
	if err := json.Unmarshal(data, &browser); err != nil {
		t.Fatal(err)
	}
	for key, generated := range map[string]json.RawMessage{"firewall": schema.GeneratedFirewallEditorDescriptor, "gatekeeper": schema.GeneratedGatekeeperEditorDescriptor, "managed_login_items": schema.GeneratedManagedLoginItemsEditorDescriptor, "notifications": schema.GeneratedNotificationsEditorDescriptor} {
		var expected, actual any
		if err := json.Unmarshal(generated, &expected); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(browser[key], &actual); err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(expected)
		got, _ := json.Marshal(actual)
		if !bytes.Equal(want, got) {
			t.Fatalf("browser/server metadata differ for %s", key)
		}
		var descriptor struct {
			AppleRevision string `json:"appleRevision"`
			PayloadType   string `json:"payloadType"`
			Fields        []struct {
				Path string `json:"path"`
			} `json:"fields"`
		}
		if err := json.Unmarshal(generated, &descriptor); err != nil {
			t.Fatal(err)
		}
		if descriptor.AppleRevision != schema.AppleDeviceManagementRevision || len(descriptor.Fields) == 0 {
			t.Fatalf("descriptor not pinned: %s", key)
		}
		for _, field := range descriptor.Fields {
			found := false
			for _, item := range schema.Items {
				if item.Family == schema.FamilyProfile && item.Name == descriptor.PayloadType && item.Path == field.Path {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("invented descriptor path: %s/%s", descriptor.PayloadType, field.Path)
			}
		}
	}
	if len(schema.GeneratedManagedLoginItemsEditorArrayItemPaths) != 1 || !schema.GeneratedManagedLoginItemsEditorArrayItemPaths["Rules.Rule"] {
		t.Fatal("canonical managed-login array position changed")
	}
}
