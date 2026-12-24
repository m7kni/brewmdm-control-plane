package schema

import (
	"encoding/json"
	"errors"
	"testing"
)

// Fixtures are constructed from Apple's pinned app.settings schema and flat
// binary-rule examples, not device-recorded execution evidence.
func TestAppSettingsNestedValidation(t *testing.T) {
	target := Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "supervised", Scope: "system"}
	for _, test := range []struct {
		name, raw string
		valid     bool
	}{
		{"flat allow and deny", `{"Allowed":{"AllowedBinaries":[{"TeamID":"EXAMPLE","SigningState":"DeveloperID"}],"DeniedBinaries":[{"SigningID":"com.example.tool","PathPrefix":"/opt/example"}],"AlwaysAllowManagedApps":true}}`, true},
		{"hash allow", `{"Allowed":{"AllowedBinaries":[{"CDHash":"0123456789012345678901234567890123456789"}]}}`, true},
		{"empty lists", `{"Allowed":{"AllowedBinaries":[],"DeniedBinaries":[]}}`, true},
		{"path-only deny", `{"Allowed":{"DeniedBinaries":[{"PathPrefix":"/"}]}}`, false},
		{"signing-only allow", `{"Allowed":{"AllowedBinaries":[{"SigningID":"com.example.tool"}]}}`, false},
		{"unknown nested key", `{"Allowed":{"Unknown":true}}`, false},
		{"unknown binary key", `{"Allowed":{"DeniedBinaries":[{"TeamID":"EXAMPLE","Unknown":true}]}}`, false},
		{"schema wrapper is not wire", `{"Allowed":{"DeniedBinaries":[{"BinaryIdentifier":{"TeamID":"EXAMPLE"}}]}}`, false},
		{"bad state", `{"Allowed":{"DeniedBinaries":[{"TeamID":"EXAMPLE","SigningState":"unsigned"}]}}`, false},
		{"bad hash length", `{"Allowed":{"DeniedBinaries":[{"CDHash":"short"}]}}`, false},
		{"empty identity", `{"Allowed":{"DeniedBinaries":[{"TeamID":""}]}}`, false},
		{"wrong scalar", `{"Allowed":{"DeniedBinaries":[{"SigningID":7}]}}`, false},
		{"wrong boolean", `{"Allowed":{"AlwaysAllowManagedApps":"true"}}`, false},
		{"wrong array", `{"Allowed":{"DeniedBinaries":{}}}`, false},
		{"null list", `{"Allowed":{"DeniedBinaries":null}}`, false},
		{"null rule", `{"Allowed":{"DeniedBinaries":[null]}}`, false},
		{"null object", `{"Allowed":null}`, false},
		{"apps unavailable on macOS", `{"Allowed":{"AllowedApps":["com.example.app"]}}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var payload map[string]any
			if err := json.Unmarshal([]byte(test.raw), &payload); err != nil {
				t.Fatal(err)
			}
			if err := ValidateAppSettings(payload, target); (err == nil) != test.valid {
				t.Fatalf("valid=%t error=%v", test.valid, err)
			}
		})
	}
}

// A refusal names the exact key, so the builder can mark its control.
func TestAppSettingsRefusalsNameTheKey(t *testing.T) {
	for _, test := range []struct{ name, scope, raw, keyPath, reason string }{
		{"list", "system", `{"Allowed":{"DeniedBinaries":{}}}`, "Allowed.DeniedBinaries", PayloadValueType},
		{"rule", "system", `{"Allowed":{"DeniedBinaries":[{"TeamID":"EXAMPLE"},null]}}`, "Allowed.DeniedBinaries.1", PayloadValueType},
		{"value type", "system", `{"Allowed":{"AllowedBinaries":[{"TeamID":7}]}}`, "Allowed.AllowedBinaries.0.TeamID", PayloadValueType},
		{"empty value", "system", `{"Allowed":{"AllowedBinaries":[{"TeamID":""}]}}`, "Allowed.AllowedBinaries.0.TeamID", PayloadValueRefused},
		{"hash length", "system", `{"Allowed":{"DeniedBinaries":[{"CDHash":"short"}]}}`, "Allowed.DeniedBinaries.0.CDHash", PayloadValueRefused},
		{"signing state", "system", `{"Allowed":{"DeniedBinaries":[{"TeamID":"EXAMPLE","SigningState":"unsigned"}]}}`, "Allowed.DeniedBinaries.0.SigningState", PayloadValueRefused},
		{"path alone", "system", `{"Allowed":{"DeniedBinaries":[{"PathPrefix":"/opt/example"}]}}`, "Allowed.DeniedBinaries.0.TeamID", PayloadCondition},
		{"signing identifier alone in an allow rule", "system", `{"Allowed":{"AllowedBinaries":[{"SigningID":"com.example.tool"}]}}`, "Allowed.AllowedBinaries.0.TeamID", PayloadCondition},
		{"managed apps", "system", `{"Allowed":{"AlwaysAllowManagedApps":"true"}}`, "Allowed.AlwaysAllowManagedApps", PayloadValueType},
		{"justification", "user", `{"Privacy":{"PermissionDefaults":{"com.example.app":{"Camera":"Allow"}}}}`, "Privacy.PermissionDefaults.com.example.app.OrganizationJustification", PayloadKeyRequired},
		{"permission choice", "user", `{"Privacy":{"PermissionDefaults":{"com.example.app":{"OrganizationJustification":"Work","Camera":"Deny"}}}}`, "Privacy.PermissionDefaults.com.example.app.Camera", PayloadValueRefused},
	} {
		t.Run(test.name, func(t *testing.T) {
			var payload map[string]any
			if err := json.Unmarshal([]byte(test.raw), &payload); err != nil {
				t.Fatal(err)
			}
			target := Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "supervised", Scope: test.scope}
			err := ValidateAppSettings(payload, target)
			var refused *PayloadError
			if !errors.As(err, &refused) || refused.KeyPath != test.keyPath || refused.Reason != test.reason {
				t.Fatalf("error = %v, want %s at %s", err, test.reason, test.keyPath)
			}
		})
	}
}

func TestAppSettingsNestedTargetAndPrivacy(t *testing.T) {
	for _, test := range []struct {
		name, os, version, scope, raw string
		valid                         bool
	}{
		{"user binary policy", "macOS", "27.0", "user", `{"Allowed":{"DeniedBinaries":[]}}`, false},
		{"old OS", "macOS", "26.0", "system", `{"Allowed":{}}`, false},
		{"iOS binaries", "iOS", "27.0", "system", `{"Allowed":{"DeniedBinaries":[]}}`, false},
		{"iOS apps", "iOS", "27.0", "system", `{"Allowed":{"AllowedApps":["com.example.app"]}}`, true},
		{"iOS denied apps", "iOS", "27.0", "system", `{"Allowed":{"DeniedApps":["com.apple.mobilenotes","com.apple.webapp"]}}`, true},
		{"iOS app rule dictionaries are refused", "iOS", "27.0", "system", `{"Allowed":{"DeniedApps":[{"AppIdentifier":"com.apple.mobilenotes"}]}}`, false},
		{"iOS empty app identifier", "iOS", "27.0", "system", `{"Allowed":{"DeniedApps":[""]}}`, false},
		{"missing app ID", "iOS", "27.0", "system", `{"Allowed":{"AllowedApps":[{}]}}`, false},
		{"dynamic privacy identifier", "macOS", "27.0", "user", `{"Privacy":{"PermissionDefaults":{"com.example.app {anchor apple generic}":{"OrganizationJustification":"Needed for work","Camera":"Allow","Location":"Always"}}}}`, true},
		{"missing justification", "macOS", "27.0", "user", `{"Privacy":{"PermissionDefaults":{"com.example.app": {"Camera":"Allow"}}}}`, false},
		{"privacy enum", "macOS", "27.0", "user", `{"Privacy":{"PermissionDefaults":{"com.example.app": {"OrganizationJustification":"Work","Camera":"Deny"}}}}`, false},
		{"privacy unknown key", "macOS", "27.0", "user", `{"Privacy":{"PermissionDefaults":{"com.example.app": {"OrganizationJustification":"Work","Unknown":"Allow"}}}}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var payload map[string]any
			if err := json.Unmarshal([]byte(test.raw), &payload); err != nil {
				t.Fatal(err)
			}
			target := Target{OS: test.os, OSVersion: test.version, Scope: test.scope, Channel: "device", Enrollment: "supervised"}
			if err := ValidateAppSettings(payload, target); (err == nil) != test.valid {
				t.Fatalf("valid=%t error=%v", test.valid, err)
			}
		})
	}
}
