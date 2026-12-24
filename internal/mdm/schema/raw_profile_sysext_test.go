package schema_test

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// Exercise the real unsigned-profile validator, not just the matcher.
func TestSystemExtensionsRawProfilePaths(t *testing.T) {
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	target := schema.Target{OS: "macOS", OSVersion: "15.0", Channel: "device", Enrollment: "device", Scope: "system"}
	for _, test := range []struct {
		name    string
		payload map[string]any
		valid   bool
	}{
		{"team array", map[string]any{"AllowedTeamIdentifiers": []any{"TEAMFIXTURE"}}, true},
		{"canonical dictionary and plural Items", map[string]any{"AllowedSystemExtensions": map[string]any{"TEAMFIXTURE": []any{"app.example.extension"}}}, true},
		{"type dictionary", map[string]any{"AllowedSystemExtensionTypes": map[string]any{"TEAMFIXTURE": []any{"NetworkExtension"}}}, true},
		{"removal dictionary", map[string]any{"RemovableSystemExtensions": map[string]any{"TEAMFIXTURE": []any{"app.example.extension"}}}, true},
		{"unknown root", map[string]any{"Unexpected": true}, false},
		{"literal ANY is not root wildcard", map[string]any{"ANY": []any{"app.example.extension"}}, false},
		{"unknown child", map[string]any{"AllowedSystemExtensions": map[string]any{"TEAMFIXTURE": map[string]any{"Unexpected": true}}}, false},
		{"unknown nested array member key", map[string]any{"AllowedSystemExtensions": map[string]any{"TEAMFIXTURE": []any{map[string]any{"Unexpected": true}}}}, false},
		{"unrelated plural suffix", map[string]any{"UnexpectedItems": "unknown"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := test.payload
			payload["PayloadType"] = "com.apple.system-extension-policy"
			payload["PayloadVersion"] = 1
			payload["PayloadIdentifier"] = "app.example.sysext.payload"
			payload["PayloadUUID"] = "11111111-1111-4111-8111-111111111111"
			raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "app.example.sysext", "PayloadUUID": "22222222-2222-4222-8222-222222222222", "PayloadDisplayName": "System extensions fixture", "PayloadContent": []any{payload}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = validator.Validate(raw, target)
			if test.valid && err != nil {
				t.Fatalf("valid pinned path rejected: %v", err)
			}
			if !test.valid && !errors.Is(err, profiles.ErrInvalidProfile) {
				t.Fatalf("unknown path accepted: %v", err)
			}
		})
	}
}

func TestSystemExtensionsPathRepairPreservesPPPC(t *testing.T) {
	target := schema.Target{OS: "macOS", OSVersion: "15.0", Channel: "device", Enrollment: "device", Scope: "system"}
	if err := schema.ValidateRawProfileKeys("com.apple.TCC.configuration-profile-policy", [][]string{{"Services", "AddressBook", "Identifier"}, {"Services", "AddressBook", "CodeRequirement"}}, target); err != nil {
		t.Fatal(err)
	}
	if err := schema.ValidateRawProfileKeys("com.apple.TCC.configuration-profile-policy", [][]string{{"Services", "AddressBook", "UnexpectedItems"}}, target); err == nil {
		t.Fatal("repair widened unrelated PPPC paths")
	}
}
